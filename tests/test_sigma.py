import json
from pathlib import Path

from triage.data.normalize import normalize_event
from triage.detect.sigma import detect, incident_from_events

FIX = Path(__file__).parent / "fixtures"
RULES = FIX / "rules"
FIXTURE_RULE_ID = "0b1f6c4e-1111-4a2b-9c3d-000000000001"


def _events():
    lines = (FIX / "winlogbeat_sample.jsonl").read_text().splitlines()
    return [normalize_event(json.loads(raw), "SDWIN-T", i) for i, raw in enumerate(lines) if raw]


def test_detect_fires_on_fixture():
    alerts, _ = detect(_events(), rules_dir=RULES)
    assert [a.rule_id for a in alerts] == [FIXTURE_RULE_ID]
    assert alerts[0].event_refs == ["SDWIN-T:2187865"]
    assert alerts[0].level == "high"
    assert alerts[0].host == "HR001.shire.com"


def test_informational_rules_dropped():
    alerts, _ = detect(_events(), rules_dir=RULES)
    assert all(a.level != "informational" for a in alerts)


def test_tags_stripped():
    alerts, tags = detect(_events(), rules_dir=RULES)
    assert "attack" not in alerts[0].model_dump_json()
    assert tags == [["attack.t1003.001"]]


def test_no_alerts_sets_detection_miss():
    quiet = [e for e in _events() if e["EventID"] != 10]
    incident, tags = incident_from_events("SDWIN-T", quiet, rules_dir=RULES)
    assert incident.detection_miss is True
    assert incident.alerts == []
    assert tags == []
    assert incident.status == "running"
