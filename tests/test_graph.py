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


@tool
def big_search(filters: dict[str, str]) -> str:
    """Fake event search returning a near-cap result, like a real 50-row page."""
    return json.dumps({"total": 300, "rows": ["x" * 60] * 60})[:3900]


def test_prompt_stays_under_context_budget():
    """Regression: Groq free tier rejects any request over 8K tokens. History must be compacted."""
    from langchain_core.messages import ToolMessage

    from triage.agent.graph import CONTEXT_CHARS

    searches = [_call("big_search", {"filters": {"n": str(i)}}, i) for i in range(10)]
    responses = [*searches, _call("finish", VALID, 99)]
    model = ScriptedChatModel(responses=responses)
    graph = build_graph([model], [big_search], step_cap=12)
    state = graph.invoke(initial_state(_incident(), EVENTS), {"recursion_limit": 100})

    assert state["verdict"] is not None
    for prompt in model.calls:
        assert sum(len(str(m.content)) for m in prompt) <= CONTEXT_CHARS
    last_prompt = model.calls[-1]
    assert last_prompt[0].content == state["messages"][0].content  # system prompt intact
    newest = [m for m in last_prompt if isinstance(m, ToolMessage)][-1]
    assert len(newest.content) > 3000  # the newest result is kept whole
    assert len(state["messages"][3].content) > 3000  # stored history is not mutated


def test_agent_prompt_history_is_capped_at_8k_chars():
    """Token budget: each agent call resends its history, so history per call is capped at 8K chars."""
    searches = [_call("big_search", {"filters": {"n": str(i)}}, i) for i in range(6)]
    model = ScriptedChatModel(responses=[*searches, _call("finish", VALID, 99)])
    graph = build_graph([model], [big_search], step_cap=12)
    state = graph.invoke(initial_state(_incident(), EVENTS), {"recursion_limit": 100})

    assert state["verdict"] is not None
    for prompt in model.calls:
        assert sum(len(str(m.content)) for m in prompt) <= 8_000


def test_tool_results_tell_the_agent_how_many_steps_are_left():
    from langchain_core.messages import ToolMessage

    state, _ = _run([_call("search_events", {"filters": {}}, 0), _call("finish", VALID, 1)], step_cap=8)
    result = next(m for m in state["messages"] if isinstance(m, ToolMessage) and m.name == "search_events")
    assert result.content.endswith("[steps left: 7]")


def test_default_step_cap_is_8():
    from triage.config import Settings

    assert Settings.model_fields["step_cap"].default == 8


ATTACK = {"T1112": {"name": "Modify Registry", "tactics": ["TA0005"]},
          "T1087.001": {"name": "Local Account", "tactics": ["TA0007"]}}


def _run_checked(responses, min_tool_calls=0):
    model = ScriptedChatModel(responses=responses)
    graph = build_graph([model], [search_events], attack=ATTACK, min_tool_calls=min_tool_calls)
    return graph.invoke(initial_state(_incident(), EVENTS), {"recursion_limit": 100}), model


def test_finish_before_investigating_is_sent_back():
    state, model = _run_checked([_call("finish", VALID, 0), _call("search_events", {"filters": {}}, 1),
                                 _call("finish", VALID, 2)], min_tool_calls=1)
    assert state["verdict"] is not None
    assert "investigate" in str(model.calls[1][-1].content).lower()


def test_tactic_mismatch_rejected_then_corrected():
    wrong = dict(VALID, tactic_id="TA0006")
    state, model = _run_checked([_call("finish", wrong, 0), _call("finish", VALID, 1)])
    assert state["verdict"].tactic_id == "TA0005"
    assert "TA0005" in str(model.calls[1][-1].content)


def test_last_attempt_is_repaired_not_failed():
    wrong = dict(VALID, tactic_id="TA0006")
    state, _ = _run_checked([_call("finish", wrong, i) for i in range(3)])
    assert state["incident"].status != "failed"
    assert state["verdict"].tactic_id == "TA0005"


def test_system_prompt_has_no_example_attack_ids():
    """Concrete example IDs (e.g. TA0006) anchor small models: qwen2.5:7b copied them on 6/9 dev cases."""
    import re

    from triage.agent.graph import PROMPTS
    text = (PROMPTS / "system.md").read_text(encoding="utf-8")
    assert not re.search(r"\bTA\d{4}\b|\bT\d{4}(\.\d{3})?\b", text)


def test_verdict_written_as_json_text_is_accepted():
    """qwen2.5:7b often answers 'Call finish' with the verdict as a ```json block instead of a tool call."""
    text = AIMessage(content="Here is my verdict:\n```json\n" + json.dumps(VALID) + "\n```")
    state, _ = _run([_call("search_events", {"filters": {}}), text])
    assert state["incident"].status != "failed"
    assert state["verdict"].tactic_id == "TA0005"


def test_empty_first_reply_is_told_to_investigate_not_to_finish():
    """Dev trace: an empty first reply went to force_finish ('Call the finish tool now') with 0 tool calls."""
    state, model = _run_checked([AIMessage(content=""), _call("search_events", {"filters": {}}, 1),
                                 _call("finish", VALID, 2)], min_tool_calls=1)
    assert state["steps"] >= 1 and state["verdict"] is not None
    assert "investigate" in str(model.calls[1][-1].content).lower()


def test_forced_finish_survives_a_stray_tool_call():
    # Groq rejects calls to tools missing from request.tools; after the step cap the model still
    # reaches for an investigation tool it used before. That must not crash the run.
    from fakes import ToolCheckingChatModel

    responses = ([_call("search_events", {"filters": {}}, i) for i in range(12)]
                 + [_call("search_events", {"filters": {}}, 98), _call("finish", VALID, 99)])
    model = ToolCheckingChatModel(responses=responses)
    graph = build_graph([model], [search_events], step_cap=12)
    state = graph.invoke(initial_state(_incident(), EVENTS), {"recursion_limit": 100})
    assert state["verdict"] is not None
    assert state["verdict"].tactic_id == "TA0005"


def test_garbled_tool_name_is_retried_not_fatal():
    # gpt-oss sometimes emits a garbled name ("name=finish"); Groq answers 400 tool_use_failed.
    from fakes import ToolCheckingChatModel

    responses = [_call("search_events", {"filters": {}}, 0), _call("name=finish", VALID, 1),
                 _call("finish", VALID, 2)]
    model = ToolCheckingChatModel(responses=responses)
    graph = build_graph([model], [search_events], step_cap=12)
    state = graph.invoke(initial_state(_incident(), EVENTS), {"recursion_limit": 100})
    assert state["verdict"] is not None
    assert state["incident"].status != "failed"


def test_rejected_forced_finish_falls_back_to_a_json_text_verdict():
    # Live trace (dev SDWIN-190518201922, gpt-oss-120b): at the verdict step the model tried
    # search_playbooks 3 times; Groq rejected each (tool_choice=finish) and the run failed.
    from fakes import ToolCheckingChatModel

    stray = [_call("search_playbooks", {"query": "registry"}, 90 + i) for i in range(3)]
    text = AIMessage(content=json.dumps(VALID))
    responses = [_call("search_events", {"filters": {}}, i) for i in range(12)] + [stray[0], text, *stray[1:]]
    model = ToolCheckingChatModel(responses=responses)
    graph = build_graph([model], [search_events], step_cap=12)
    state = graph.invoke(initial_state(_incident(), EVENTS), {"recursion_limit": 100})
    assert state["incident"].status != "failed"
    assert state["verdict"].tactic_id == "TA0005"
    assert "json" in str(model.calls[-1][-1].content).lower()


def test_verdict_step_forces_the_finish_tool():
    # With every tool bound at the verdict step, the model kept investigating instead of finishing;
    # the verdict step must force `finish` (tool_choice) while the agent step stays free.
    from fakes import ToolCheckingChatModel

    responses = [_call("search_events", {"filters": {}}, i) for i in range(12)] + [_call("finish", VALID, 99)]
    model = ToolCheckingChatModel(responses=responses)
    graph = build_graph([model], [search_events], step_cap=12)
    state = graph.invoke(initial_state(_incident(), EVENTS), {"recursion_limit": 100})
    assert state["verdict"] is not None
    assert model.choices[0] is None
    assert model.choices[-1] == "finish"
