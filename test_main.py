"""Automatische tests. De bronnen en de AI worden nagebootst: er is geen key of internet nodig."""

import json

import groq
import httpx
import pytest
from fastapi.testclient import TestClient

import ai
import main
import parsers
import priority
import sources
from parsers import Package

client = TestClient(main.app)
RealGroq = groq.AsyncGroq
V3 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8
LOW = "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"  # 1.8


def record(vuln_id, name, fixed, aliases=(), vector=V3, ecosystem="PyPI", introduced="0", **extra):
    events = [{"introduced": introduced}] + ([{"fixed": fixed}] if fixed else [])
    return {
        "id": vuln_id, "summary": f"Problem in {name}", "aliases": list(aliases),
        "severity": [{"type": "CVSS_V3", "score": vector}] if vector else [],
        "affected": [{"package": {"name": name, "ecosystem": ecosystem}, "ranges": [{"type": "ECOSYSTEM", "events": events}]}],
        **extra,
    }


DB = [
    record("GHSA-aaaa-aaaa-aaaa", "hot", "1.5.0", ["CVE-2025-1111"], LOW),
    record("PYSEC-2025-1", "hot", "1.5.0", ["CVE-2025-1111"], None),  # zelfde lek, andere naam
    record("GHSA-bbbb-bbbb-bbbb", "big", "2.0.0", ["CVE-2025-2222"]),
    record("GHSA-cccc-cccc-cccc", "big", "2.1.0", ["CVE-2025-2223"], LOW, introduced="2.0.0"),
    record("GHSA-dddd-dddd-dddd", "calm", "1.0.1", ["CVE-2025-3333"], LOW),
    record("GHSA-eeee-eeee-eeee", "stuck", None, ["CVE-2025-4444"], LOW),
    record("GHSA-ffff-ffff-ffff", "gone", "9.0.0", withdrawn="2025-01-01T00:00:00Z"),
    record("MAL-2025-1", "evil", None, vector=None, ecosystem="npm"),
    record("GHSA-gggg-gggg-gggg", "deep", "1.2.0", ["CVE-2025-5555"], ecosystem="npm"),
]


def is_hit(r, query):
    a = r["affected"][0]
    if (a["package"]["name"], a["package"]["ecosystem"]) != (query["package"]["name"], query["package"]["ecosystem"]):
        return False
    key = lambda v: priority.version_key(query["package"]["ecosystem"], v)
    events = {k: v for e in a["ranges"][0]["events"] for k, v in e.items()}
    return key(events["introduced"]) <= key(query["version"]) and ("fixed" not in events or key(query["version"]) < key(events["fixed"]))


@pytest.fixture(autouse=True)
def world(monkeypatch):
    main.limiter.reset()
    sources._details.clear()
    sources._kev.update(time=0.0, items=None)
    state = {"down": set(), "plan": None, "ai_status": 200, "sent": None}

    def server(request):
        url = str(request.url)
        if any(part in url for part in state["down"]):
            return httpx.Response(503)
        if "querybatch" in url:
            queries = json.loads(request.content)["queries"]
            return httpx.Response(200, json={"results": [
                {"vulns": hits} if (hits := [{"id": r["id"]} for r in DB if is_hit(r, q)]) else {} for q in queries]})
        if "/vulns/" in url:
            return httpx.Response(200, json=next(r for r in DB if r["id"] == url.split("/")[-1]))
        if "kev-data" in url:
            return httpx.Response(200, json={"catalogVersion": "1", "vulnerabilities": [
                {"cveID": "CVE-2025-1111", "dateAdded": "2025-05-05", "knownRansomwareCampaignUse": "Known"}]})
        return httpx.Response(200, json={"data": [
            {"cve": c, "epss": "0.02" if c == "CVE-2025-1111" else "0.001"} for c in request.url.params["cve"].split(",")]})

    def ai_server(request):
        state["sent"] = json.loads(request.content)
        content = state["plan"] if isinstance(state["plan"], str) else json.dumps(state["plan"] or {"summary": "Goed plan.", "explanations": []})
        return httpx.Response(state["ai_status"], json={
            "id": "1", "object": "chat.completion", "created": 1, "model": "m",
            "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": content}}]})

    monkeypatch.setattr(sources, "new_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(server)))
    monkeypatch.setattr(ai.groq, "AsyncGroq", lambda **o: RealGroq(
        **(o | {"max_retries": 0}), http_client=httpx.AsyncClient(transport=httpx.MockTransport(ai_server))))
    monkeypatch.setenv("GROQ_API_KEY", "test")
    return state


def scan(text, ip="1.1.1.1", **extra):
    return client.post("/scan", json={"manifest": text, **extra}, headers={"X-Forwarded-For": ip})


PROJECT = "calm==1.0.0\nbig==1.0.0\nhot==1.0.0\nfine==1.0.0\ngone==1.0.0"


# ---------- De volgorde ----------

def test_exploited_goes_before_a_higher_cvss():
    body = scan(PROJECT).json()
    assert [(a["package"], a["priority"]) for a in body["actions"]] == [("hot", "now"), ("big", "this_week"), ("calm", "later")]
    hot = body["actions"][0]["vulnerabilities"][0]
    assert hot["exploited"] and hot["ransomware"] and hot["cvss"] < 4
    assert body["counts"] == {"now": 1, "this_week": 1, "plan": 0, "later": 1}
    assert body["packages_checked"] == 5 and body["packages_vulnerable"] == 3


def test_same_vulnerability_is_counted_once():
    assert len(scan("hot==1.0.0").json()["actions"][0]["vulnerabilities"]) == 1


def test_withdrawn_report_does_not_count():
    assert scan("gone==1.0.0").json()["actions"] == []


@pytest.mark.parametrize("epss, severity, expected", [
    (0.5, "low", "this_week"), (0.0, "critical", "this_week"), (0.02, "low", "plan"),
    (0.0, "high", "plan"), (None, "unknown", "plan"), (None, "medium", "later")])
def test_priority_rules(epss, severity, expected):
    assert priority.tier_of({"malicious": False, "exploited": False, "epss": epss, "severity": severity}) == expected


# ---------- De nieuwe versie ----------

def test_new_version_is_checked_again():
    big = scan("big==1.0.0").json()["actions"][0]
    assert big["update_to"] == "2.1.0"  # 2.0.0 lost het eerste lek op, maar heeft er zelf ook een
    assert big["still_open"] == [] and big["major_update"]
    assert big["command"] == 'pip install "big==2.1.0"'


def test_no_fix_available():
    stuck = scan("stuck==1.0.0").json()["actions"][0]
    assert stuck["update_to"] is None and stuck["command"] is None


def test_malicious_package_must_be_removed():
    evil = scan('{"dependencies": {"evil": "1.0.0"}}').json()["actions"][0]
    assert evil["priority"] == "now" and evil["command"] == "npm uninstall evil"


@pytest.mark.parametrize("ecosystem, versions", [
    ("npm", ["1.2.3-beta.2", "1.2.3-beta.11", "1.2.3", "1.10.0", "2.0.0"]),
    ("PyPI", ["1.0rc1", "1.0", "1.0.post1", "1.9", "1.10"])])
def test_versions_are_sorted_correctly(ecosystem, versions):
    assert sorted(reversed(versions), key=lambda v: priority.version_key(ecosystem, v)) == versions


@pytest.mark.parametrize("old, new, major", [("1.2.0", "1.9.0", False), ("1.2.0", "2.0.0", True), ("0.1.0", "0.2.0", True), ("2.10", "2.10.1", False)])
def test_major_update(old, new, major):
    assert priority.is_major_update(old, new) is major


def test_cvss_4_is_read():
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    assert priority.base_score({"severity": [{"type": "CVSS_V4", "score": vector}]}) == 9.3


# ---------- De bestanden ----------

def test_requirements():
    text = "\n".join([
        "# commentaar", "Flask_Login[x]==0.5.0 ; python_version > '3.8'  # uitleg", "-r other.txt", "requests>=2.0,<3",
        "numpy", "a==1.0 \\", "    --hash=sha256:abc", "@@@", "pkg @ https://x.be/a.zip"])
    kind, found, skipped = parsers.parse(text)
    assert kind == "requirements.txt"
    assert found == [Package("PyPI", "flask-login", "0.5.0"), Package("PyPI", "requests", "2.0", exact=False), Package("PyPI", "a", "1.0")]
    assert [s["package"] for s in skipped] == ["numpy", "@@@", "pkg"]


def test_package_json():
    _, found, skipped = parsers.parse('{"dependencies": {"a": "^1.2.3", "@s/b": "2.0.0", "c": "latest"}}')
    assert found == [Package("npm", "a", "1.2.3", exact=False), Package("npm", "@s/b", "2.0.0")]
    assert skipped == [{"package": "c", "reason": "no version"}]


def test_lockfile_shows_indirect_packages():
    lock = {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"a": "^1.0.0"}}, "node_modules/a": {"version": "1.0.0"},
        "node_modules/a/node_modules/deep": {"version": "1.0.0"}, "node_modules/local": {"link": True}}}
    deep = scan(json.dumps(lock)).json()["actions"][0]
    assert deep["package"] == "deep" and not deep["direct"] and deep["command"] is None


def test_old_lockfile():
    lock = {"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0", "dependencies": {"deep": {"version": "1.0.0"}}}}}
    assert {p.name for p in parsers.parse(json.dumps(lock))[1]} == {"a", "deep"}


@pytest.mark.parametrize("text", ["{broken", "# alleen commentaar", '{"name": "x"}', '{"dependencies": [1]}'])
def test_unreadable_file(text):
    assert scan(text).status_code == 422


def test_too_many_packages():
    assert scan("\n".join(f"p{i}==1.0" for i in range(301))).status_code == 422


def test_only_packages_without_version():
    body = scan("numpy\nflask").json()
    assert body["packages_checked"] == 0 and len(body["skipped"]) == 2


def test_examples_are_readable():
    for name, count in (("requirements.txt", 5), ("package.json", 4)):
        kind, found, _ = parsers.parse((main.WEB_PAGE.parent / "examples" / name).read_text())
        assert kind == name and len(found) == count


# ---------- De AI ----------

def plan_for(package, why, check="Test.", summary="Begin met hot."):
    return {"summary": summary, "explanations": [{"package": package, "why": why, "check": check}]}


def test_ai_text_is_used(world):
    world["plan"] = plan_for("hot", "CVE-2025-1111 wordt misbruikt. Neem 1.5.0.")
    body = scan("hot==1.0.0").json()
    assert body["actions"][0]["explained_by"] == "ai" and body["summary"] == "Begin met hot."
    assert body["sources"]["ai"] == "used" and body["sources"]["ai_texts_rejected"] == 0


@pytest.mark.parametrize("why", ["Zie CVE-2099-9999.", "Update naar 7.7.7.", "Neem versie 1.6.", ""])
def test_invented_facts_are_rejected(world, why):
    world["plan"] = plan_for("hot", why)
    body = scan("hot==1.0.0").json()
    assert body["actions"][0]["explained_by"] == "rules" and body["sources"]["ai_texts_rejected"] == 1
    assert "misbruiken dit lek nu al" in body["actions"][0]["why"]


def test_ai_cannot_change_the_order_or_add_packages(world):
    world["plan"] = plan_for("invented", "Doe dit eerst.")
    assert [a["package"] for a in scan("hot==1.0.0").json()["actions"]] == ["hot"]


@pytest.mark.parametrize("plan, status", [("geen json", 200), ("{}", 200), (None, 500), (None, 429)])
def test_plan_still_works_when_ai_fails(world, plan, status):
    world.update(plan=plan, ai_status=status)
    body = scan("hot==1.0.0").json()
    assert body["sources"]["ai"] == "unavailable" and body["actions"][0]["priority"] == "now"


def test_plan_works_without_key(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY")
    assert scan("hot==1.0.0").json()["sources"]["ai"] == "unavailable"


def test_ai_is_not_called_for_a_clean_project(world):
    body = scan("fine==1.0.0", language="en").json()
    assert body["sources"]["ai"] == "not_needed" and world["sent"] is None
    assert body["summary"].startswith("No known vulnerabilities")


@pytest.mark.parametrize("language, name", ai.LANGUAGES.items())
def test_language(world, language, name):
    scan("hot==1.0.0", language=language)
    assert f"Write in {name}" in world["sent"]["messages"][0]["content"]


def test_all_languages_have_the_same_texts():
    assert len({tuple(sorted(t)) for t in ai.TEXT.values()}) == 1


# ---------- De bronnen ----------

def test_osv_down_gives_an_error_and_never_says_safe(world):
    world["down"] = {"osv.dev"}
    assert scan("hot==1.0.0").status_code == 502


def test_other_sources_down_is_reported(world):
    world["down"] = {"kev-data", "first.org"}
    body = scan("hot==1.0.0").json()
    assert body["sources"]["cisa_kev"] == "unavailable" and body["sources"]["epss"] == "unavailable"
    assert body["actions"][0]["vulnerabilities"][0]["epss"] is None


def test_too_many_vulnerabilities_is_reported(monkeypatch):
    monkeypatch.setattr(sources, "MAX_DETAILS", 1)
    assert scan(PROJECT).json()["complete"] is False


def test_one_cve():
    body = client.get("/cve/cve-2025-1111").json()
    assert body == {"cve": "CVE-2025-1111", "exploited": True, "ransomware": True, "date_added": "2025-05-05", "epss": 0.02}
    assert client.get("/cve/CVE-2025-2222").json()["exploited"] is False
    assert client.get("/cve/hello").status_code == 422


# ---------- Beveiliging ----------

def test_visitor_limit():
    assert [scan("fine==1.0.0").status_code for _ in range(6)] == [200] * 5 + [429]
    assert scan("fine==1.0.0", ip="2.2.2.2").status_code == 200


def test_everyone_limit():
    codes = [scan("fine==1.0.0", ip=f"3.3.3.{i}").status_code for i in range(21)]
    assert codes == [200] * 20 + [429]


def test_file_upload():
    send = lambda data: client.post("/scan/file", files={"file": ("requirements.txt", data)}, data={"language": "en"})
    assert send(b"hot==1.0.0").json()["actions"][0]["package"] == "hot"
    assert send(b"\xff\xfe\x00\x01").status_code == 415
    assert send(b"a" * (main.MAX_FILE + 1)).status_code == 413


def test_too_large_request_is_refused():
    assert client.post("/scan", content=b"x" * (2 * main.MAX_FILE)).status_code == 413


def test_wrong_language():
    assert scan("hot==1.0.0", language="xx").status_code == 422


def test_pages_and_headers():
    response = client.get("/")
    assert response.status_code == 200 and response.headers["X-Content-Type-Options"] == "nosniff"
    assert client.get("/health").json() == {"status": "ok", "ai_configured": True}
    assert client.get("/docs").status_code == 200
