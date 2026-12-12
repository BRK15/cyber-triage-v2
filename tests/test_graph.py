import json

from fakes import ScriptedChatModel
from langchain_core.messages import AIMessage
from langchain_core.tools import tool

from triage.agent.graph import build_graph, initial_state
from triage.schemas import Alert, Incident

VALID = {
    "tactic_id": "TA0005",
    "techniques": [{"technique_id": "T1112", "confidence": 0.8}],
    "severity": "high",
    "summary": "Registry modified to enable WDigest plaintext credentials.",
    "evidence": ["D:1"],
    "actions": [{"kind": "isolate_host", "target": "HR001", "reason": "credential theft prep"}],
}


@tool
def search_events(filters: dict[str, str], group_by: str | None = None) -> str:
    """Fake event search."""
    return json.dumps({"total": 0, "rows": []})


def _call(name, args, i=0):
    return AIMessage(content="", tool_calls=[{"name": name, "args": args, "id": f"c{i}"}])


def _incident(alerts=True):
    a = [Alert(rule_id="r1", title="Wdigest Enable UseLogonCredential", level="high",
               host="HR001", event_refs=["D:1"])] if alerts else []
    return Incident(id="i1", dataset_id="D", alerts=a, detection_miss=not alerts, status="running")


EVENTS = [{"EventID": 13, "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": "HR001",
           "Image": "reg.exe", "TargetObject": "HKLM\\...\\WDigest\\UseLogonCredential", "ref": f"D:{i}",
           "ts": "t"} for i in range(300)]


def _run(responses, incident=None, step_cap=12):
    model = ScriptedChatModel(responses=responses)
    graph = build_graph([model], [search_events], step_cap=step_cap)
    state = graph.invoke(initial_state(incident or _incident(), EVENTS), {"recursion_limit": 100})
    return state, model


def test_agent_calls_tool_then_finishes():
    state, _ = _run([_call("search_events", {"filters": {"EventID": "13"}}), _call("finish", VALID, 1)])
    assert state["verdict"].tactic_id == "TA0005"
    assert state["steps"] == 1
    assert state["incident"].verdict.techniques[0].technique_id == "T1112"


def test_step_cap_forces_finish():
    responses = [_call("search_events", {"filters": {}}, i) for i in range(12)] + [_call("finish", VALID, 99)]
    state, model = _run(responses)
    assert state["steps"] == 12
    assert state["verdict"] is not None
    assert "step limit" in str(model.calls[-1][-1].content).lower()


def test_malformed_finish_retries_then_fails():
    bad = dict(VALID, tactic_id="TA12")
    state, model = _run([_call("finish", bad, i) for i in range(3)])
    assert state["incident"].status == "failed"
    assert "verdict" in state["incident"].error.lower()
    assert len(model.calls) == 3


def test_malformed_finish_recovers_on_retry():
    state, _ = _run([_call("finish", dict(VALID, tactic_id="bad"), 0), _call("finish", VALID, 1)])
    assert state["incident"].status != "failed"
    assert state["verdict"].tactic_id == "TA0005"


def test_detection_miss_uses_raw_sample():
    _, model = _run([_call("finish", VALID)], incident=_incident(alerts=False))
    first_prompt = "\n".join(str(m.content) for m in model.calls[0])
    assert "no sigma alerts" in first_prompt.lower()
    sample = json.loads(first_prompt.split("RAW_SAMPLE:", 1)[1].strip().split("\n", 1)[0])
    assert 0 < len(sample["rows"]) <= 200


def test_prompt_has_no_attack_tags():
    _, model = _run([_call("search_events", {"filters": {}}), _call("finish", VALID, 1)])
    for call in model.calls:
        for m in call:
            assert "attack.t" not in str(m.content).lower()
