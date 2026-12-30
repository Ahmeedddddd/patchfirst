"""PatchFirst: vertelt welke package je eerst moet updaten, en waarom."""

import os
from pathlib import Path
from typing import Annotated, Literal

from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi import Path as UrlPath
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

import ai
import parsers
import priority
import sources
from parsers import Package

# ---------- 1. Instellingen ----------

load_dotenv()  # leest de geheime key uit het bestand .env

MAX_FILE = 1024 * 1024  # 1 MB
MAX_ROUNDS = 3  # zo vaak zoeken we een nieuwere versie als de eerste ook lekken heeft
WEB_PAGE = Path(__file__).with_name("index.html")
Language = Literal["nl", "fr", "en"]
Priority = Literal["now", "this_week", "plan", "later"]


# ---------- 2. Wat komt binnen en wat gaat terug? ----------

class ScanRequest(BaseModel):
    manifest: str = Field(
        min_length=3, max_length=MAX_FILE,
        description="The content of a requirements.txt, package.json or package-lock.json. It is not stored.",
        examples=["jinja2==2.10\nrequests==2.19.0\nlangflow==1.2.0"],
    )
    language: Language = Field(default="nl", description="Language of the explanation.")


class Vulnerability(BaseModel):
    id: str
    summary: str
    severity: Literal["critical", "high", "medium", "low", "unknown"]
    cvss: float | None = Field(description="Severity from 0 to 10.")
    epss: float | None = Field(description="Chance (0 to 1) of an attack in the next 30 days.")
    exploited: bool = Field(description="In the CISA list of vulnerabilities that are used in real attacks.")
    ransomware: bool = Field(description="CISA knows that ransomware groups use it.")
    malicious: bool = Field(description="The package itself is malware.")
    fixed_in: str | None
    priority: Priority
    url: str


class Action(BaseModel):
    package: str
    ecosystem: Literal["PyPI", "npm"]
    current: str
    current_is_exact: bool = Field(description="False: your file has a range (^4.17.0). We checked the lowest version.")
    direct: bool = Field(description="False: another package brings this one in, or the file does not say it.")
    priority: Priority
    update_to: str | None = Field(description="Lowest version we found that fixes the vulnerabilities.")
    still_open: list[str] = Field(description="Vulnerabilities that this version still has.")
    major_update: bool = Field(description="The update can break your code.")
    command: str | None
    why: str
    check: str
    explained_by: Literal["ai", "rules"]
    vulnerabilities: list[Vulnerability]


class Sources(BaseModel):
    osv: Literal["ok"] = "ok"
    cisa_kev: Literal["ok", "unavailable"]
    epss: Literal["ok", "unavailable"]
    ai: Literal["used", "unavailable", "not_needed"]
    ai_texts_rejected: int = Field(description="AI texts with a CVE or version that is not in the data.")


class ScanResponse(BaseModel):
    file_type: str
    packages_checked: int
    packages_vulnerable: int
    counts: dict[Priority, int] = Field(description="Number of packages per priority.")
    summary: str
    actions: list[Action] = Field(description="What to do, most urgent first.")
    skipped: list[dict] = Field(description="Packages we could not check, and why.")
    complete: bool = Field(description="False: there were too many vulnerabilities to look up in one scan.")
    sources: Sources


class CveResponse(BaseModel):
    cve: str
    exploited: bool | None = Field(description="null: the CISA list was not available.")
    ransomware: bool | None
    date_added: str | None
    epss: float | None


# ---------- 3. De scan ----------

async def lookup(client, packages: list[Package]) -> tuple[list[list[dict]], bool]:
    """Zoekt de lekken per package. Ingetrokken meldingen tellen niet mee."""
    ids = await sources.find_ids(client, packages)
    unique = list(dict.fromkeys(i for row in ids for i in row))
    details = await sources.get_details(client, unique[:sources.MAX_DETAILS])
    found = [[details[i] for i in row if i in details and not details[i].get("withdrawn")] for row in ids]
    return found, len(unique) <= sources.MAX_DETAILS


async def safe_versions(client, packages: list[Package], found: list[list[dict]]) -> dict[int, tuple[str, list[str]]]:
    """Zoekt per package een versie zonder deze lekken, en controleert die versie opnieuw bij OSV."""
    targets: dict[int, str] = {}
    left: dict[int, list[str]] = {}
    current = dict(enumerate(found))
    for _ in range(MAX_ROUNDS):
        changed = []
        for i, records in current.items():
            at = Package(packages[i].ecosystem, packages[i].name, targets.get(i, packages[i].version))
            fixes = [f for f in (priority.fixed_version(r, at) for r in records) if f]
            if fixes:
                targets[i] = max(fixes, key=lambda v: priority.version_key(at.ecosystem, v))
                changed.append(i)
        if not changed:
            break
        again, _ = await lookup(client, [Package(packages[i].ecosystem, packages[i].name, targets[i]) for i in changed])
        current = dict(zip(changed, again, strict=True))
        for i, records in current.items():
            left[i] = [short_id(group) for group in priority.merge(records)]
    return {i: (version, left.get(i, [])) for i, version in targets.items()}


def short_id(group: list[dict]) -> str:
    names = sorted(n for r in group for n in (r["id"], *(r.get("aliases") or [])))
    return next((n for n in names if n.startswith("CVE-")), group[0]["id"])


def command_for(package: Package, version: str | None, malicious: bool) -> str | None:
    if malicious:
        return f"pip uninstall {package.name}" if package.ecosystem == "PyPI" else f"npm uninstall {package.name}"
    if not version or not package.direct:
        return None  # een indirecte package update je via de package die ze meebrengt
    return f'pip install "{package.name}=={version}"' if package.ecosystem == "PyPI" else f"npm install {package.name}@{version}"


async def scan(text: str, language: str) -> ScanResponse:
    try:
        kind, packages, skipped = parsers.parse(text)
    except parsers.ManifestError as error:
        raise HTTPException(422, str(error))

    async with sources.new_client() as client:
        try:
            found, complete = await lookup(client, packages) if packages else ([], True)
            vulnerable = [i for i, records in enumerate(found) if records]
            cves = sorted({n for i in vulnerable for r in found[i] for n in (r["id"], *(r.get("aliases") or [])) if n.startswith("CVE-")})
            kev = await sources.get_kev(client)
            epss = await sources.get_epss(client, cves)
            targets = await safe_versions(client, [packages[i] for i in vulnerable], [found[i] for i in vulnerable])
        except sources.SourceError as error:
            raise HTTPException(502, str(error))

    actions = []
    for n, i in enumerate(vulnerable):
        package = packages[i]
        vulns = sorted((priority.describe(g, package, kev, epss) for g in priority.merge(found[i])), key=priority.order)
        malicious = any(v["malicious"] for v in vulns)
        version, still_open = (None, []) if malicious else targets.get(n, (None, []))
        actions.append({
            "package": package.name, "ecosystem": package.ecosystem,
            "current": package.version, "current_is_exact": package.exact, "direct": package.direct,
            "priority": vulns[0]["priority"], "epss": vulns[0]["epss"], "cvss": vulns[0]["cvss"],
            "exploited": any(v["exploited"] for v in vulns), "ransomware": any(v["ransomware"] for v in vulns),
            "malicious": malicious, "update_to": version, "still_open": still_open,
            "major_update": bool(version) and priority.is_major_update(package.version, version),
            "command": command_for(package, version, malicious), "vulnerabilities": vulns,
        })
    actions.sort(key=priority.order)
    explained = await ai.explain(actions, len(packages), language)
    if not packages:
        explained["summary"] = ai.TEXT[language]["clean"]

    return ScanResponse(
        file_type=kind, packages_checked=len(packages), packages_vulnerable=len(actions),
        counts={t: sum(a["priority"] == t for a in actions) for t in priority.TIERS},
        summary=explained["summary"], actions=actions, skipped=skipped, complete=complete,
        sources=Sources(
            cisa_kev="ok" if kev is not None else "unavailable", epss="ok" if epss is not None else "unavailable",
            ai=explained["ai"], ai_texts_rejected=explained["rejected"],
        ),
    )


# ---------- 4. Rate limiting ----------

def get_visitor(request: Request) -> str:
    """IP-adres van de bezoeker. Render zet het eerst in X-Forwarded-For."""
    forwarded = request.headers.get("x-forwarded-for", "")
    return forwarded.split(",")[0].strip() or request.client.host


def everyone(request: Request) -> str:
    """Dezelfde sleutel voor iedereen: zo blijft de gratis AI-limiet beschermd."""
    return "everyone"


limiter = Limiter(key_func=get_visitor)
visitor_limit = limiter.shared_limit("5/minute", scope="visitor")
everyone_limit = limiter.shared_limit("20/minute;200/day", scope="everyone", key_func=everyone)


# ---------- 5. De API zelf ----------

app = FastAPI(
    title="PatchFirst API",
    description="Send the package file of your project (requirements.txt, package.json or package-lock.json). The API "
    "finds the known vulnerabilities, checks which ones are used in real attacks right now, and tells you **what to "
    "update first**. Fixed rules decide the order with data from OSV, CISA and EPSS. AI only explains it, and every "
    "CVE and version in that explanation is checked. Your file is not stored.",
    version="1.0.0",
)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


@app.middleware("http")
async def protect(request: Request, call_next):
    """Weigert te grote requests vóór ze gelezen worden, en zet veilige headers."""
    size = request.headers.get("content-length", "0")
    if size.isdigit() and int(size) > MAX_FILE * 1.3:  # JSON maakt een bestand iets groter
        return JSONResponse({"detail": "The file is too large. The maximum is 1 MB."}, status_code=413)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.get("/", include_in_schema=False)
def home():
    return FileResponse(WEB_PAGE)


@app.get("/health", summary="Check if the API is online")
def health():
    return {"status": "ok", "ai_configured": bool(os.getenv("GROQ_API_KEY"))}


@app.post("/scan", summary="What should I update first?")
@visitor_limit
@everyone_limit
async def scan_text(request: Request, body: ScanRequest) -> ScanResponse:
    return await scan(body.manifest, body.language)


@app.post("/scan/file", summary="The same, with a file upload")
@visitor_limit
@everyone_limit
async def scan_file(
    request: Request,
    file: Annotated[UploadFile, File(description="requirements.txt, package.json or package-lock.json, at most 1 MB.")],
    language: Annotated[Language, Form()] = "nl",
) -> ScanResponse:
    data = await file.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise HTTPException(413, "The file is too large. The maximum is 1 MB.")
    try:
        return await scan(data.decode("utf-8-sig"), language)
    except UnicodeDecodeError:
        raise HTTPException(415, "Only text files are allowed.")


@app.get("/cve/{cve}", summary="Is this vulnerability used in real attacks? (without AI)")
@limiter.limit("20/minute")
async def one_cve(
    request: Request,
    cve: Annotated[str, UrlPath(pattern=r"^[Cc][Vv][Ee]-\d{4}-\d{4,9}$", examples=["CVE-2025-29927"])],
) -> CveResponse:
    cve = cve.upper()
    async with sources.new_client() as client:
        kev = await sources.get_kev(client)
        epss = await sources.get_epss(client, [cve])
    hit = (kev or {}).get(cve)
    return CveResponse(
        cve=cve,
        exploited=None if kev is None else hit is not None,
        ransomware=None if kev is None else bool(hit and hit["ransomware"]),
        date_added=hit["date_added"] if hit else None,
        epss=(epss or {}).get(cve),
    )
