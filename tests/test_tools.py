import json

import httpx
import pytest
from fakes import KeywordEmbedding

from triage.config import Settings
from triage.schemas import TechniqueGuess, Verdict
from triage.tools.events import search_events
from triage.tools.intel import ThreatIntel
from triage.tools.memory import IncidentMemory
from triage.tools.playbooks import PlaybookIndex


def _events(n):
    return [
        {"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": "HR001",
         "Image": f"C:\\Windows\\proc{i % 3}.exe", "ref": f"D:{i}", "ts": "t", "Message": "x" * 500}
        for i in range(n)
    ]


def test_search_events_caps_rows():
    out = search_events(_events(100_000), {"EventID": "1"})
    data = json.loads(out)  # still valid JSON after shrinking
    assert data["total"] == 100_000
    assert len(out) <= 4000
    assert len(data["rows"]) <= 50


def test_search_events_drops_message_field():
    out = json.loads(search_events(_events(2), {}))
    assert "Message" not in out["rows"][0]


def test_search_events_group_by():
    data = json.loads(search_events(_events(10), {}, group_by="Image"))
    counts = [g["count"] for g in data["groups"]]
    assert counts == sorted(counts, reverse=True)
    assert sum(counts) == 10


def _intel(tmp_path, handler, **keys):
    settings = Settings(_env_file=None, data_dir=tmp_path, **keys)
    client = httpx.Client(transport=httpx.MockTransport(handler))
    return ThreatIntel(settings, client=client, sleep=lambda s: None)


def test_intel_private_ip_skips_api(tmp_path):
    def handler(request):
        raise AssertionError("API must not be called for private IPs")

    intel = _intel(tmp_path, handler, abuseipdb_api_key="k", virustotal_api_key="k")
    assert intel.lookup("10.0.0.5", "ip")["status"] == "internal"


def test_intel_missing_key_unavailable(tmp_path):
    intel = _intel(tmp_path, lambda r: httpx.Response(500))
    assert intel.lookup("8.8.8.8", "ip")["status"] == "unavailable"


def test_intel_cache_hit(tmp_path):
    calls = []

    def handler(request):
        calls.append(request.url)
        return httpx.Response(200, json={"data": {"abuseConfidenceScore": 0, "totalReports": 0}})

    intel = _intel(tmp_path, handler, abuseipdb_api_key="k")
    first = intel.lookup("8.8.8.8", "ip")
    second = intel.lookup("8.8.8.8", "ip")
    assert first == second
    assert len(calls) == 1


def test_intel_retries_429_then_succeeds(tmp_path):
    responses = [httpx.Response(429), httpx.Response(429),
                 httpx.Response(200, json={"data": {"abuseConfidenceScore": 90, "totalReports": 12}})]

    intel = _intel(tmp_path, lambda r: responses.pop(0), abuseipdb_api_key="k")
    result = intel.lookup("45.33.32.156", "ip")
    assert result["status"] == "ok"
    assert result["abuse_score"] == 90


def test_intel_gives_up_after_max_retries(tmp_path):
    intel = _intel(tmp_path, lambda r: httpx.Response(429), abuseipdb_api_key="k")
    assert intel.lookup("45.33.32.156", "ip")["status"] == "error"


def _verdict():
    return Verdict(tactic_id="TA0006", techniques=[TechniqueGuess(technique_id="T1003.006", confidence=0.9)],
                   severity="critical", summary="DCSync from workstation", evidence=["D:1"], actions=[])


def test_memory_roundtrip_and_clear(tmp_path):
    mem = IncidentMemory(tmp_path / "mem", embedding_function=KeywordEmbedding())
    mem.add("inc1", "domain replication dcsync from workstation", _verdict())
    hits = mem.search("dcsync replication", k=3)
    assert hits[0]["incident_id"] == "inc1"
    assert hits[0]["tactic_id"] == "TA0006"
    mem.clear()
    assert mem.search("dcsync", k=3) == []


@pytest.fixture
def tiny_index(tmp_path):
    idx = PlaybookIndex(tmp_path / "chroma", embedding_function=KeywordEmbedding())
    idx.add_documents([
        ("T1112", "Modify Registry: adversaries modify the registry, e.g. WDigest UseLogonCredential."),
        ("T1003.006", "OS Credential Dumping: DCSync abuses directory replication."),
        ("T1059.001", "PowerShell command and scripting interpreter."),
    ])
    return idx


def test_playbook_search_returns_technique(tiny_index):
    out = json.loads(tiny_index.search("registry modification wdigest", k=2))
    assert out[0]["id"] == "T1112"


def test_make_tools_names_and_event_binding(tmp_path, tiny_index):
    from triage.tools import make_tools

    intel = _intel(tmp_path, lambda r: httpx.Response(500))
    mem = IncidentMemory(tmp_path / "mem", embedding_function=KeywordEmbedding())
    tools = make_tools(_events(5), mem, intel=intel, playbooks=tiny_index)
    by_name = {t.name: t for t in tools}
    assert set(by_name) == {"search_events", "threat_intel", "search_playbooks", "similar_incidents"}
    out = json.loads(by_name["search_events"].invoke({"filters": {"Image": "proc1"}}))
    assert out["total"] == 2
    intel_out = json.loads(by_name["threat_intel"].invoke({"indicator": "10.1.1.1", "kind": "ip"}))
    assert intel_out["status"] == "internal"


def test_intel_rejects_malformed_indicators_without_calling_apis(tmp_path):
    # The indicator is chosen by the LLM (steerable by log text): it must never shape the request path.
    def handler(request):
        raise AssertionError(f"API must not be called: {request.url}")

    intel = _intel(tmp_path, handler, abuseipdb_api_key="k", virustotal_api_key="k")
    assert intel.lookup("../../users/me", "domain")["status"] == "invalid"
    assert intel.lookup("not-a-hash", "hash")["status"] == "invalid"
    assert intel.lookup("HR001\\admin", "ip")["status"] == "invalid"
    assert intel.lookup("dc01.shire.local", "domain")["status"] == "internal"


def test_intel_valid_domain_still_looked_up(tmp_path):
    seen = []

    def handler(request):
        seen.append(request.url.path)
        return httpx.Response(404)

    intel = _intel(tmp_path, handler, virustotal_api_key="k")
    assert intel.lookup("evil.example.com", "domain")["status"] == "ok"
    assert seen == ["/api/v3/domains/evil.example.com"]
