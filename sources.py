"""Haalt lekken op uit drie openbare bronnen: OSV, CISA KEV en EPSS. Geen key nodig."""

import asyncio
import time

import httpx

from parsers import Package

OSV = "https://api.osv.dev/v1"
# Officiële kopie van de KEV-lijst op de GitHub van CISA.
KEV = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
EPSS = "https://api.first.org/data/v1/epss"

HOUR = 3600
MAX_DETAILS = 400  # meer lekken dan dit halen we niet op voor één scan

_kev: dict = {"time": 0.0, "items": None, "version": None}
_details: dict[str, tuple[float, dict]] = {}


class SourceError(RuntimeError):
    """De belangrijkste bron (OSV) antwoordt niet."""


def new_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=20, headers={"User-Agent": "PatchFirst (student project)"})


async def find_ids(client: httpx.AsyncClient, packages: list[Package]) -> list[list[str]]:
    """Vraagt OSV in één keer welke lekken bij elke package en versie horen."""
    results: list[list[str]] = [[] for _ in packages]
    todo = [(i, None) for i in range(len(packages))]
    try:
        for _ in range(5):  # OSV werkt met pagina's
            if not todo:
                break
            queries = []
            for i, token in todo:
                p = packages[i]
                query = {"package": {"ecosystem": p.ecosystem, "name": p.name}, "version": p.version}
                queries.append(query | ({"page_token": token} if token else {}))
            answer = await client.post(f"{OSV}/querybatch", json={"queries": queries})
            answer.raise_for_status()
            following = []
            for (i, _), result in zip(todo, answer.json()["results"], strict=True):
                results[i] += [v["id"] for v in result.get("vulns") or []]
                if result.get("next_page_token"):
                    following.append((i, result["next_page_token"]))
            todo = following
    except (httpx.HTTPError, KeyError, ValueError) as error:
        raise SourceError("The vulnerability database (OSV) does not answer.") from error
    return results


async def get_details(client: httpx.AsyncClient, ids: list[str]) -> dict[str, dict]:
    """Haalt de uitleg bij elk lek op, met hoogstens 15 vragen tegelijk."""
    now = time.time()
    gate = asyncio.Semaphore(15)

    async def one(vuln_id: str) -> tuple[str, dict]:
        cached = _details.get(vuln_id)
        if cached and now - cached[0] < 12 * HOUR:
            return vuln_id, cached[1]
        async with gate:
            answer = await client.get(f"{OSV}/vulns/{vuln_id}")
            answer.raise_for_status()
        if len(_details) > 3000:  # geheugen op de gratis server is beperkt
            _details.clear()
        data = answer.json()
        # Alleen bewaren wat we gebruiken: sommige records zijn heel groot.
        slim = {k: data[k] for k in ("id", "summary", "aliases", "withdrawn", "severity") if k in data}
        slim["details"] = (data.get("details") or "")[:300]
        slim["label"] = (data.get("database_specific") or {}).get("severity")
        slim["affected"] = [
            {"package": a.get("package") or {}, "ranges": a.get("ranges") or []} for a in data.get("affected") or []
        ]
        _details[vuln_id] = (now, slim)
        return vuln_id, slim

    try:
        return dict(await asyncio.gather(*(one(i) for i in ids)))
    except (httpx.HTTPError, ValueError) as error:
        raise SourceError("The vulnerability database (OSV) does not answer.") from error


async def get_kev(client: httpx.AsyncClient) -> dict[str, dict] | None:
    """Lekken die aanvallers nu al misbruiken. None betekent: bron niet bereikbaar."""
    if _kev["items"] is not None and time.time() - _kev["time"] < 6 * HOUR:
        return _kev["items"]
    try:
        answer = await client.get(KEV)
        answer.raise_for_status()
        data = answer.json()
        _kev["items"] = {
            v["cveID"]: {"date_added": v["dateAdded"], "ransomware": v.get("knownRansomwareCampaignUse") == "Known"}
            for v in data["vulnerabilities"]
        }
        _kev["version"], _kev["time"] = data.get("catalogVersion"), time.time()
    except (httpx.HTTPError, KeyError, ValueError) as error:
        print("KEV error:", type(error).__name__)  # een oudere lijst is beter dan geen lijst
    return _kev["items"]


async def get_epss(client: httpx.AsyncClient, cves: list[str]) -> dict[str, float] | None:
    """Kans (0 tot 1) dat een lek binnen 30 dagen misbruikt wordt."""
    scores: dict[str, float] = {}
    try:
        for start in range(0, len(cves), 80):
            answer = await client.get(EPSS, params={"cve": ",".join(cves[start:start + 80]), "limit": 100})
            answer.raise_for_status()
            scores |= {row["cve"]: float(row["epss"]) for row in answer.json()["data"]}
    except (httpx.HTTPError, KeyError, ValueError) as error:
        print("EPSS error:", type(error).__name__)
        return None
    return scores
