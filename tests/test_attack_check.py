from triage.agent.attack_check import check_attack, repair
from triage.schemas import Verdict

ATTACK = {
    "T1112": {"name": "Modify Registry", "tactics": ["TA0005"]},
    "T1087.001": {"name": "Local Account", "tactics": ["TA0007"]},
}


def _v(tactic="TA0005", techs=("T1112",)):
    return Verdict(tactic_id=tactic, techniques=[{"technique_id": t, "confidence": 0.5} for t in techs],
                   severity="medium", summary="s", evidence=[], actions=[])


def test_valid_verdict_passes():
    assert check_attack(_v(), ATTACK) is None


def test_unknown_technique_rejected():
    msg = check_attack(_v(techs=("T1112", "T9999")), ATTACK)
    assert "T9999" in msg


def test_tactic_must_belong_to_top_technique():
    msg = check_attack(_v(tactic="TA0006", techs=("T1087.001",)), ATTACK)
    assert "TA0007" in msg and "Local Account" in msg


def test_repair_drops_unknown_and_aligns_tactic():
    fixed = repair(_v(tactic="TA0006", techs=("T9999", "T1087.001")), ATTACK)
    assert [t.technique_id for t in fixed.techniques] == ["T1087.001"]
    assert fixed.tactic_id == "TA0007"


def test_repair_keeps_consistent_tactic():
    assert repair(_v(), ATTACK).tactic_id == "TA0005"


def test_repair_none_when_no_known_technique():
    assert repair(_v(techs=("T9999",)), ATTACK) is None
