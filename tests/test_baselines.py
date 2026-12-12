import json

from fakes import ScriptedChatModel
from langchain_core.messages import AIMessage
from test_graph import VALID, _incident

from triage.eval.baselines import baseline_fixed_pipeline, baseline_sigma_tags, baseline_single_prompt

META = {"T1112": {"name": "Modify Registry", "tactics": ["TA0005"]},
        "T1003.001": {"name": "LSASS Memory", "tactics": ["TA0006"]}}

EVENTS = [
    {"EventID": 3, "Computer": "HR001", "Image": "powershell.exe", "SourceIp": "10.0.0.5",
     "DestinationIp": "8.8.8.8", "ref": "D:1", "ts": "t"},
    {"EventID": 13, "Computer": "HR001", "Image": "reg.exe", "TargetObject": "HKLM\\WDigest",
     "ref": "D:2", "ts": "t"},
]


def _finish(args=VALID):
    return AIMessage(content="", tool_calls=[{"name": "finish", "args": args, "id": "f1"}])


def test_sigma_tags_majority():
    v = baseline_sigma_tags([["attack.t1112"], ["attack.t1112"], ["attack.t1003.001"]], meta=META)
    assert v.techniques[0].technique_id == "T1112"
    assert v.tactic_id == "TA0005"
    assert [t.technique_id for t in v.techniques] == ["T1112", "T1003.001"]


def test_sigma_tags_none_returns_none():
    assert baseline_sigma_tags([], meta=META) is None
    assert baseline_sigma_tags([[], []], meta=META) is None


class Spy:
    def __init__(self, log):
        self.log = log

    def lookup(self, indicator, kind):
        self.log.append(("intel", indicator))
        return {"indicator": indicator, "status": "clean"}

    def search(self, query, k=4):
        self.log.append(("playbooks", query))
        return "T1112 Modify Registry"


def test_fixed_pipeline_calls_in_order():
    log = []
    model = ScriptedChatModel(responses=[_finish()])
    v = baseline_fixed_pipeline(_incident(), EVENTS, [model], intel=Spy(log), playbooks=Spy(log))
    assert v.tactic_id == "TA0005"
    kinds = [k for k, _ in log]
    assert kinds == ["intel", "intel", "playbooks"]  # every IP first, then playbooks on alert titles
    assert {i for k, i in log if k == "intel"} == {"10.0.0.5", "8.8.8.8"}
    assert "Wdigest" in log[-1][1]
    assert len(model.calls) == 1  # one synthesis call, no tool choice
    prompt = json.dumps([str(m.content) for m in model.calls[0]])
    assert "EventID" in prompt and "8.8.8.8" in prompt  # log summary + intel reach the synthesis


def test_single_prompt_one_call():
    model = ScriptedChatModel(responses=[_finish()])
    v = baseline_single_prompt(_incident(), EVENTS, [model])
    assert v.techniques[0].technique_id == "T1112"
    assert len(model.calls) == 1


def test_single_prompt_gets_same_attack_check_as_agent():
    """Fairness: baselines get the same ATT&CK retry/repair as the agent."""
    model = ScriptedChatModel(responses=[_finish(dict(VALID, tactic_id="TA0006")), _finish()])
    v = baseline_single_prompt(_incident(), EVENTS, [model], attack=META)
    assert v.tactic_id == "TA0005"
    assert "TA0005" in str(model.calls[1][-1].content)


def test_baseline_accepts_verdict_written_as_json_text():
    model = ScriptedChatModel(responses=[AIMessage(content="```json\n" + json.dumps(VALID) + "\n```")])
    assert baseline_single_prompt(_incident(), EVENTS, [model]).tactic_id == "TA0005"
