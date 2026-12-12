import pytest
from pydantic import ValidationError

from triage.schemas import Alert, TechniqueGuess, Verdict


def _verdict(**overrides):
    data = {
        "tactic_id": "TA0005",
        "techniques": [{"technique_id": "T1112", "confidence": 0.8}],
        "severity": "high",
        "summary": "WDigest downgrade via registry.",
        "evidence": ["SDWIN-190518201922:41524"],
        "actions": [],
    }
    data.update(overrides)
    return Verdict(**data)


def test_verdict_rejects_bad_technique():
    with pytest.raises(ValidationError):
        TechniqueGuess(technique_id="T99999", confidence=0.5)


def test_verdict_rejects_bad_tactic():
    with pytest.raises(ValidationError):
        _verdict(tactic_id="TA12")


def test_verdict_sorts_techniques():
    v = _verdict(
        techniques=[
            {"technique_id": "T1003.001", "confidence": 0.2},
            {"technique_id": "T1112", "confidence": 0.9},
        ]
    )
    assert v.techniques[0].confidence == 0.9


def test_verdict_caps_techniques():
    four = [{"technique_id": f"T100{i}", "confidence": 0.1} for i in range(4)]
    with pytest.raises(ValidationError):
        _verdict(techniques=four)


def test_alert_has_no_tags_field():
    assert "tags" not in Alert.model_fields
