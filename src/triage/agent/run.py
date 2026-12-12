"""Wire real components (data, Sigma, tools, LLMs, tracing, checkpoints) into a triage run."""

import sqlite3
from functools import lru_cache

from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.types import Command

from triage.agent.attack_check import attack_meta
from triage.agent.graph import build_graph, initial_state
from triage.agent.respond import approval_nodes
from triage.config import get_settings
from triage.data.mordor import load_events
from triage.detect.sigma import incident_from_events
from triage.llm import get_chat_models, tracing_callbacks
from triage.schemas import Decision, Incident
from triage.tools import make_tools
from triage.tools.memory import IncidentMemory


@lru_cache
def get_checkpointer() -> SqliteSaver:
    path = get_settings().data_dir / "checkpoints.sqlite"
    path.parent.mkdir(parents=True, exist_ok=True)
    return SqliteSaver(sqlite3.connect(path, check_same_thread=False))


@lru_cache
def get_memory() -> IncidentMemory:
    return IncidentMemory(get_settings().data_dir / "memory")


def run_config(thread_id: str) -> dict:
    return {"configurable": {"thread_id": thread_id}, "callbacks": tracing_callbacks(),
            "recursion_limit": 100, "run_name": "triage", "metadata": {"thread_id": thread_id}}


def _graph(tools, memory: IncidentMemory, checkpointer):
    s = get_settings()
    return build_graph(get_chat_models(), tools, checkpointer=checkpointer, step_cap=s.step_cap,
                       extra_nodes=approval_nodes(memory, s.data_dir / "actions.jsonl"),
                       attack=attack_meta(), min_tool_calls=1)


def start_incident(dataset_id: str) -> tuple[Incident, list]:
    """Detect alerts and create the incident (fast); the agent runs separately."""
    events = load_events(dataset_id)
    incident, _hidden_tags = incident_from_events(dataset_id, events)  # tags never reach the agent
    return incident, events


def run_triage(dataset_id: str, thread_id: str | None = None, checkpointer=None,
               memory: IncidentMemory | None = None, incident: Incident | None = None,
               config: dict | None = None) -> tuple[Incident, dict]:
    """Triage one recording until the verdict pauses for approval (or fails)."""
    events = load_events(dataset_id)
    if incident is None:
        incident, _ = incident_from_events(dataset_id, events)
    memory = memory or get_memory()
    graph = _graph(make_tools(events, memory), memory, checkpointer or get_checkpointer())
    cfg = config or run_config(thread_id or incident.id)
    graph.invoke(initial_state(incident, events), cfg)
    state = graph.get_state(cfg).values
    return state["incident"], state


def stream_until_pause(graph, state: dict, cfg: dict, on_step) -> Incident:
    """Run the graph, reporting each tool call (and its result) through on_step."""
    pending: dict[str, dict] = {}
    for update in graph.stream(state, cfg, stream_mode="updates"):
        for node, delta in update.items():
            for msg in (delta or {}).get("messages", []) if isinstance(delta, dict) else []:
                for call in getattr(msg, "tool_calls", None) or []:
                    pending[call["id"]] = {"tool": call["name"], "args": call["args"], "summary": ""}
                    if call["name"] == "finish":
                        on_step(pending.pop(call["id"]) | {"summary": "verdict submitted"})
                call_id = getattr(msg, "tool_call_id", None)
                if node == "tools" and call_id in pending:
                    on_step(pending.pop(call_id) | {"summary": str(msg.content)[:200]})
    return graph.get_state(cfg).values["incident"]


def run_triage_streaming(placeholder: Incident, on_step) -> Incident:
    """API runner: detect alerts for the placeholder incident, then stream the agent until it pauses."""
    events = load_events(placeholder.dataset_id)
    detected, _hidden_tags = incident_from_events(placeholder.dataset_id, events)
    incident = detected.model_copy(update={"id": placeholder.id})
    on_step({"tool": "sigma", "args": {}, "summary": f"{len(incident.alerts)} Sigma alert(s)"})
    memory = get_memory()
    graph = _graph(make_tools(events, memory), memory, get_checkpointer())
    return stream_until_pause(graph, initial_state(incident, events), run_config(incident.id), on_step)


def resume_triage(thread_id: str, decision: Decision, checkpointer=None,
                  memory: IncidentMemory | None = None) -> Incident:
    """Resume a paused incident with the human decision; tools aren't needed after the verdict."""
    memory = memory or get_memory()
    graph = _graph([], memory, checkpointer or get_checkpointer())
    out = graph.invoke(Command(resume=decision.model_dump()), run_config(thread_id))
    return out["incident"]
