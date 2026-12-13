import json
import sqlite3

from fakes import KeywordEmbedding, ScriptedChatModel
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.types import Command
from test_graph import EVENTS, VALID, _call, _incident, search_events

from triage.agent.graph import build_graph, initial_state
from triage.agent.respond import approval_nodes
from triage.schemas import Decision
from triage.tools.memory import IncidentMemory


def _graph(tmp_path, responses=()):
    saver = SqliteSaver(sqlite3.connect(tmp_path / "ckpt.sqlite", check_same_thread=False))
    memory = IncidentMemory(tmp_path / "mem", embedding_function=KeywordEmbedding())
    model = ScriptedChatModel(responses=list(responses))
    nodes = approval_nodes(memory, tmp_path / "actions.jsonl")
    return build_graph([model], [search_events], checkpointer=saver, extra_nodes=nodes), memory


CFG = {"configurable": {"thread_id": "t1"}}


def _start(tmp_path):
    graph, memory = _graph(tmp_path, [_call("finish", VALID)])
    graph.invoke(initial_state(_incident(), EVENTS), CFG)
    return graph, memory


def _actions(tmp_path):
    path = tmp_path / "actions.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def test_pauses_for_approval(tmp_path):
    graph, _ = _start(tmp_path)
    state = graph.get_state(CFG)
    assert state.values["incident"].status == "awaiting_approval"
    assert state.next == ("approve",)
    assert _actions(tmp_path) == []


def test_resume_after_restart(tmp_path):
    _start(tmp_path)
    fresh, _ = _graph(tmp_path)  # new graph + new connection, same sqlite file
    decision = Decision(approved=True, channel="dashboard")
    out = fresh.invoke(Command(resume=decision.model_dump()), CFG)
    assert out["incident"].status == "closed"
    rows = _actions(tmp_path)
    assert len(rows) == 1
    assert rows[0] | {"ts": None} == {"incident_id": "i1", "kind": "isolate_host", "target": "HR001",
                                      "approved": True, "channel": "dashboard", "ts": None}


def test_reject_logs_not_executed(tmp_path):
    graph, _ = _start(tmp_path)
    out = graph.invoke(Command(resume={"approved": False, "reason": "false positive",
                                       "channel": "telegram"}), CFG)
    assert out["incident"].status == "closed"
    assert [r["approved"] for r in _actions(tmp_path)] == [False]


def test_memory_written_after_close(tmp_path):
    graph, memory = _start(tmp_path)
    graph.invoke(Command(resume={"approved": True, "channel": "dashboard"}), CFG)
    assert memory.ids() == ["i1"]


def test_stream_reports_steps_and_pauses(tmp_path):
    from triage.agent.run import stream_until_pause

    script = [_call("search_events", {"filters": {"EventID": "13"}}), _call("finish", VALID, 1)]
    graph, _ = _graph(tmp_path, script)
    steps = []
    incident = stream_until_pause(graph, initial_state(_incident(), EVENTS), CFG, steps.append)
    assert incident.status == "awaiting_approval"
    assert [s["tool"] for s in steps] == ["search_events", "finish"]
    assert steps[0]["args"] == {"filters": {"EventID": "13"}}
    assert "total" in steps[0]["summary"]


def test_rejected_verdict_is_not_remembered(tmp_path):
    # A rejected verdict may be wrong, or steered by injected log text: it must not guide future triage.
    graph, memory = _start(tmp_path)
    graph.invoke(Command(resume={"approved": False, "reason": "false positive", "channel": "dashboard"}), CFG)
    assert memory.ids() == []
