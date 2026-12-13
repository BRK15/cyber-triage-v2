"""Human-in-the-loop response: pause for approval, then 'execute' (log) the actions.

Actions are simulated: nothing touches a real host. Every decision is appended to an
action log, approved or not.
"""

import json
from datetime import UTC, datetime
from pathlib import Path

from langgraph.types import interrupt

from triage.agent.state import TriageState
from triage.schemas import Decision, Incident
from triage.tools.memory import IncidentMemory


def execute_actions(incident: Incident, decision: Decision, log_path: Path) -> list[dict]:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(UTC).isoformat()
    rows = [{"incident_id": incident.id, "kind": a.kind, "target": a.target,
             "approved": decision.approved, "channel": decision.channel, "ts": ts}
            for a in (incident.verdict.actions if incident.verdict else [])]
    with log_path.open("a", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row) + "\n")
    return rows


def approval_nodes(memory: IncidentMemory, actions_log: Path):
    """Returns a hook for build_graph(extra_nodes=...): adds await → approve → execute → END."""

    def mark_awaiting(state: TriageState):
        # Separate node so the status change is checkpointed before the interrupt.
        return {"incident": state["incident"].model_copy(update={"status": "awaiting_approval"})}

    def approve(state: TriageState):
        raw = interrupt({"incident_id": state["incident"].id,
                         "verdict": state["verdict"].model_dump()})
        return {"decision": Decision.model_validate(raw)}

    def execute(state: TriageState):
        incident = state["incident"]
        execute_actions(incident, state["decision"], actions_log)
        closed = incident.model_copy(update={"status": "closed"})
        if state["decision"].approved:  # rejected verdicts (wrong or injected) never guide future triage
            memory.add(incident.id, incident.verdict.summary, incident.verdict)
        return {"incident": closed}

    def add(g) -> str:
        g.add_node("await_approval", mark_awaiting)
        g.add_node("approve", approve)
        g.add_node("execute", execute)
        g.add_edge("await_approval", "approve")
        g.add_edge("approve", "execute")
        g.add_edge("execute", "__end__")
        return "await_approval"

    return add
