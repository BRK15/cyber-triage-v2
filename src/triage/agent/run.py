"""Wire real components (data, Sigma, tools, LLMs, tracing) into a triage run."""

from triage.agent.graph import build_graph, initial_state
from triage.config import get_settings
from triage.data.mordor import load_events
from triage.detect.sigma import incident_from_events
from triage.llm import get_chat_models, tracing_callbacks
from triage.schemas import Incident
from triage.tools import make_tools
from triage.tools.memory import IncidentMemory


def run_config(thread_id: str) -> dict:
    return {"configurable": {"thread_id": thread_id}, "callbacks": tracing_callbacks(),
            "recursion_limit": 100, "run_name": "triage", "metadata": {"thread_id": thread_id}}


def run_triage(dataset_id: str, thread_id: str | None = None, checkpointer=None,
               memory: IncidentMemory | None = None) -> tuple[Incident, dict]:
    """Triage one recording. Returns the incident and the final graph state."""
    s = get_settings()
    events = load_events(dataset_id)
    incident, _hidden_tags = incident_from_events(dataset_id, events)  # tags never reach the agent
    memory = memory or IncidentMemory(s.data_dir / "memory")
    graph = build_graph(get_chat_models(), make_tools(events, memory), checkpointer=checkpointer,
                        step_cap=s.step_cap)
    state = graph.invoke(initial_state(incident, events), run_config(thread_id or incident.id))
    return state["incident"], state
