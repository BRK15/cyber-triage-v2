import json
from pathlib import Path

from triage.data.normalize import normalize_event

FIX = Path(__file__).parent / "fixtures"


def _lines(name):
    return [json.loads(line) for line in (FIX / name).read_text().splitlines() if line.strip()]


def test_normalize_winlogbeat():
    raw = _lines("winlogbeat_sample.jsonl")[0]
    ev = normalize_event(raw, "SDWIN-190518201922", 0)
    assert ev["EventID"] == 10
    assert ev["Channel"] == "Microsoft-Windows-Sysmon/Operational"
    assert ev["Computer"] == "HR001.shire.com"
    assert "SourceImage" in ev  # lifted out of event_data
    assert "event_data" not in ev
    assert ev["ref"] == "SDWIN-190518201922:2187865"
    assert ev["ts"].startswith("2019-05-18T")


def test_normalize_flat_passthrough():
    raw = _lines("flat_sample.jsonl")[0]
    ev = normalize_event(raw, "SDWIN-X", 7)
    assert ev["EventID"] == raw["EventID"]
    assert ev["Channel"] == raw["Channel"]
    assert ev["Computer"] == raw["Hostname"]
    assert ev["ref"] == "SDWIN-X:7"
    assert ev["ts"] == raw["@timestamp"]
