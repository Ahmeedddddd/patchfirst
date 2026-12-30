"""Bepaalt de volgorde: wat moet je eerst updaten? Vaste regels, zonder AI."""

import re

from cvss import CVSS3, CVSS4
from cvss.exceptions import CVSSError
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from parsers import Package

TIERS = ["now", "this_week", "plan", "later"]
EPSS_HIGH, EPSS_MEDIUM = 0.10, 0.01
LABELS = {"LOW": "low", "MODERATE": "medium", "MEDIUM": "medium", "HIGH": "high", "CRITICAL": "critical"}


# ---------- Versies vergelijken ----------

def version_key(ecosystem: str, version: str):
    if ecosystem == "PyPI":
        try:
            return Version(version)
        except InvalidVersion:
            return Version("0")
    # npm: 1.2.3-beta.1 komt vóór 1.2.3
    core, _, pre = version.split("+")[0].partition("-")
    numbers = tuple(int(n) for n in re.findall(r"\d+", core)[:3])
    numbers += (0,) * (3 - len(numbers))
    parts = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")) if pre else ()
    return numbers, not pre, parts


def is_major_update(old: str, new: str) -> bool:
    """1.x naar 2.x kan je code breken. Bij 0.x geldt dat ook voor 0.1 naar 0.2."""
    a, b = (re.findall(r"\d+", v) + ["0", "0"] for v in (old, new))
    return a[0] != b[0] or (a[0] == "0" and a[1] != b[1])


def fixed_version(record: dict, package: Package) -> str | None:
    """De laagste versie waarin dit lek opgelost is, voor de versie die je nu gebruikt."""
    key = lambda v: version_key(package.ecosystem, v)
    same = canonicalize_name if package.ecosystem == "PyPI" else str
    current, options = key(package.version), []
    for affected in record["affected"]:
        info = affected["package"]
        if info.get("ecosystem") != package.ecosystem or same(info.get("name", "")) != package.name:
            continue
        for version_range in affected["ranges"]:
            if version_range.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            introduced = None
            for event in version_range.get("events") or []:
                if "introduced" in event:
                    introduced = event["introduced"]
                elif "fixed" in event and introduced is not None:
                    if key(introduced) <= current < key(event["fixed"]):
                        options.append(event["fixed"])
    return min(options, key=key, default=None)


# ---------- Ernst ----------

def base_score(record: dict) -> float | None:
    """Rekent de CVSS-score uit de officiële vector."""
    vectors = {s.get("type"): s.get("score", "") for s in record.get("severity") or []}
    for kind, reader in (("CVSS_V3", CVSS3), ("CVSS_V4", CVSS4)):
        if kind in vectors:
            try:
                return float(reader(vectors[kind]).scores()[0] if kind == "CVSS_V3" else reader(vectors[kind]).base_score)
            except (CVSSError, ValueError, TypeError):
                continue
    return None


def severity_of(score: float | None, label: str | None) -> str:
    if score is None:
        return LABELS.get(str(label).upper(), "unknown")
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    return "medium" if score >= 4 else "low"


def tier_of(vuln: dict) -> str:
    if vuln["malicious"] or vuln["exploited"]:
        return "now"
    epss = vuln["epss"] or 0
    if epss >= EPSS_HIGH or vuln["severity"] == "critical":
        return "this_week"
    if epss >= EPSS_MEDIUM or vuln["severity"] in ("high", "unknown"):
        return "plan"
    return "later"


# ---------- Lekken samenvoegen ----------

def merge(records: list[dict]) -> list[list[dict]]:
    """Hetzelfde lek staat vaak onder meerdere namen (GHSA, PYSEC, CVE). Tel het één keer."""
    groups: list[tuple[set, list]] = []
    for record in records:
        names, members = {record["id"], *(record.get("aliases") or [])}, [record]
        for group in [g for g in groups if g[0] & names]:
            names |= group[0]
            members = group[1] + members
            groups.remove(group)
        groups.append((names, members))
    # Eerst het GitHub-record: dat heeft meestal de beste samenvatting en score.
    return [sorted(members, key=lambda r: not r["id"].startswith("GHSA")) for _, members in groups]


def describe(group: list[dict], package: Package, kev: dict | None, epss: dict | None) -> dict:
    names = {n for r in group for n in (r["id"], *(r.get("aliases") or []))}
    cves = sorted(n for n in names if n.startswith("CVE-"))
    hits = [kev[c] for c in cves if kev and c in kev]
    score = next((s for s in map(base_score, group) if s is not None), None)
    fixes = [f for f in (fixed_version(r, package) for r in group) if f]
    main = group[0]
    malicious = any(n.startswith("MAL-") for n in names)
    vuln = {
        "id": cves[0] if cves else main["id"],
        "summary": (next((r["summary"] for r in group if r.get("summary")), None) or main["details"] or main["id"])[:200],
        "severity": "critical" if malicious else severity_of(score, next((r["label"] for r in group if r.get("label")), None)),
        "cvss": score,
        "epss": max((epss[c] for c in cves if epss and c in epss), default=None),
        "exploited": bool(hits),
        "ransomware": any(h["ransomware"] for h in hits),
        "malicious": malicious,
        "fixed_in": min(fixes, key=lambda v: version_key(package.ecosystem, v), default=None),
        "url": f"https://osv.dev/vulnerability/{main['id']}",
    }
    return vuln | {"priority": tier_of(vuln)}


def order(vuln_or_action: dict):
    """Sorteert: eerst het niveau, dan de kans op misbruik, dan de ernst."""
    v = vuln_or_action
    return TIERS.index(v["priority"]), -(v["epss"] or 0), -(v["cvss"] or 0), v.get("id") or v.get("package")
