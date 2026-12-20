"""Single-agent triage graph (mode A).

agent ──tool calls──► tools ──► agent ... (until `finish` or the step cap)
  │                     └─ step cap reached ─► force_finish
  ├─ finish call ─► finish ─► END
  └─ no tool call ─► force_finish ─► finish
finish ── invalid verdict ─► retry (max 2 retries) ─► finish
finish (or no tool call) before `min_tool_calls` real tool calls ─► told to investigate first ─► agent
With `attack` (technique id -> {name, tactics}), verdicts are checked against ATT&CK; the last attempt
is repaired (unknown IDs dropped, tactic aligned) instead of failing.
"""

import json
import re
from collections import Counter
from pathlib import Path

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.tools import BaseTool
from langchain_core.utils.function_calling import convert_to_openai_tool
from langgraph.graph import END, START, StateGraph
from pydantic import ValidationError

from triage.agent.attack_check import check_attack, repair
from triage.agent.state import TriageState
from triage.llm import chain
from triage.schemas import Event, Incident, Verdict
from triage.tools.events import MAX_CHARS, _slim

PROMPTS = Path(__file__).parent / "prompts"
MAX_FINISH_ATTEMPTS = 3
RAW_SAMPLE_ROWS = 40
# Prompt budget per LLM call (message text only). Groq free tier caps a request at 8K tokens
# including tool schemas (~1K) and the reply; JSON runs ~3 chars/token, so 14K chars ≈ 4.7K tokens.
CONTEXT_CHARS = 14_000
# The agent resends its whole history on every call, so its budget is tighter than a one-shot
# baseline's: ~8K chars keeps a 12-call run near half the tokens of the 14K budget.
AGENT_CONTEXT_CHARS = 8_000
STUB_CHARS = 200
INTERESTING_IDS = {1, 3, 7, 8, 10, 11, 12, 13, 17, 22, 4104, 4624, 4625, 4648, 4662, 4672, 4688,
                   4697, 4698, 4720, 4732, 5140, 5145, 7045}


def _finish_tool() -> dict:
    spec = convert_to_openai_tool(Verdict)
    spec["function"]["name"] = "finish"
    spec["function"]["description"] = "Submit the final triage verdict. Call exactly once."
    return spec


FINISH_TOOL = _finish_tool()
TEXT_VERDICT = ("Tools are closed now. Reply with only your final verdict as one JSON object, no other text, "
                "with the finish tool's arguments. JSON schema: "
                + json.dumps(FINISH_TOOL["function"]["parameters"], separators=(",", ":")))


def text_finish_args(message) -> dict | None:
    """Verdict JSON written in the message text instead of a finish tool call (common with small models)."""
    content = message.content if isinstance(getattr(message, "content", None), str) else ""
    match = re.search(r"\{.*\}", content, re.S)
    if not match:
        return None
    try:
        args = json.loads(match.group(0))
    except json.JSONDecodeError:
        return None
    return args if isinstance(args, dict) and "tactic_id" in args else None


def fit_context(messages: list, budget: int = CONTEXT_CHARS) -> list:
    """Shrink the oldest tool results to stubs until the prompt fits the budget.

    Returns a new list; the graph state keeps every result whole. Tool messages keep their
    tool_call_id, so every tool call still has its paired result (providers require that).
    """
    out = list(messages)
    total = sum(len(str(m.content)) for m in out)
    for i, m in enumerate(out[:-1]):  # never the newest message
        if total <= budget:
            break
        if isinstance(m, ToolMessage) and len(str(m.content)) > STUB_CHARS:
            stub = str(m.content)[:STUB_CHARS] + " …[older result truncated to fit context; re-run if needed]"
            total -= len(str(m.content)) - len(stub)
            out[i] = m.model_copy(update={"content": stub})
    return out


def _raw_sample(events: list[Event]) -> str:
    picked = [e for e in events if e.get("EventID") in INTERESTING_IDS] or events
    step = max(1, len(picked) // RAW_SAMPLE_ROWS)
    rows = [_slim(e) for e in picked[::step][:RAW_SAMPLE_ROWS]]
    sample = {
        "event_id_counts": dict(Counter(e.get("EventID") for e in events).most_common(15)),
        "top_images": dict(Counter(str(e["Image"]) for e in events if e.get("Image")).most_common(10)),
        "rows": rows,
    }
    out = json.dumps(sample)
    while len(out) > MAX_CHARS * 2 and sample["rows"]:
        sample["rows"].pop()
        out = json.dumps(sample)
    return out


def initial_state(incident: Incident, events: list[Event]) -> TriageState:
    hosts = sorted({e.get("Computer", "") for e in events if e.get("Computer")})
    lines = [f"Incident {incident.id} from recording {incident.dataset_id}.",
             f"{len(events)} events from hosts: {', '.join(hosts[:10])}."]
    if incident.alerts:
        lines.append(f"Sigma raised {len(incident.alerts)} alert(s):")
        for a in incident.alerts:
            lines.append(f"- [{a.level}] {a.title} on {a.host} ({len(a.event_refs)} events, "
                         f"e.g. refs {', '.join(a.event_refs[:3])})")
    else:
        lines.append("No Sigma alerts fired for this recording. Triage from the raw events.")
        lines.append("RAW_SAMPLE: " + _raw_sample(events))
    return {
        "incident": incident,
        "messages": [SystemMessage((PROMPTS / "system.md").read_text(encoding="utf-8")),
                     HumanMessage("\n".join(lines))],
        "steps": 0,
        "verdict": None,
        "finish_attempts": 0,
        "decision": None,
    }


def build_graph(models: list[BaseChatModel], tools: list[BaseTool], checkpointer=None,
                step_cap: int = 12, extra_nodes=None, attack: dict | None = None, min_tool_calls: int = 0):
    by_name = {t.name: t for t in tools}

    def tools_used(state: TriageState) -> int:
        return sum(1 for m in state["messages"] if isinstance(m, ToolMessage) and m.name in by_name)
    agent_llm = chain(models, lambda m: m.bind_tools([*tools, FINISH_TOOL]))
    # Same tool list as the agent: Groq rejects (400 tool_use_failed) any call to a tool not in the request,
    # and after a long investigation the model still reaches for one. tool_choice forces `finish`
    # (providers that ignore it, like Ollama, get stray calls sent back by the `finish` node).
    finish_llm = chain(models, lambda m: m.bind_tools([*tools, FINISH_TOOL], tool_choice="finish"))

    # No tools bound: the last way to get a verdict when the model will not call `finish`.
    text_llm = chain(models, lambda m: m)

    def ask(llm, messages, config) -> AIMessage:
        try:
            return llm.invoke(fit_context(messages, AGENT_CONTEXT_CHARS), config)
        except Exception as exc:
            if "tool_use_failed" not in str(exc):
                raise
            if llm is finish_llm:
                # Forced `finish` rejected: the model reached for another tool (live: search_playbooks
                # three times in a row). Ask without tools for the verdict as JSON text instead.
                return ask_text(messages, config)
            # Provider rejected a garbled tool call (e.g. "name=finish"): treat it as an empty reply,
            # so the graph nudges and retries (bounded by step cap / finish attempts) instead of crashing.
            return AIMessage(content="")

    def ask_text(messages, config) -> AIMessage:
        nudge = HumanMessage(TEXT_VERDICT)
        return text_llm.invoke(fit_context([*messages, nudge], AGENT_CONTEXT_CHARS), config)

    def agent(state: TriageState, config):
        return {"messages": [ask(agent_llm, state["messages"], config)]}

    def route_agent(state: TriageState) -> str:
        calls = state["messages"][-1].tool_calls if isinstance(state["messages"][-1], AIMessage) else []
        if any(c["name"] == "finish" for c in calls):
            return "tools" if tools_used(state) < min_tool_calls else "finish"
        if calls:
            return "tools"
        if tools_used(state) < min_tool_calls:
            return "investigate" if state["steps"] < step_cap else "force_finish"
        return "finish" if text_finish_args(state["messages"][-1]) else "force_finish"

    def run_tools(state: TriageState):
        results = []
        for call in state["messages"][-1].tool_calls:
            tool = by_name.get(call["name"])
            try:
                if call["name"] == "finish":
                    out = ("Too early: investigate first. Check the evidence with search_events (or another "
                           "tool), then call finish.")
                else:
                    out = tool.invoke(call["args"]) if tool else f"Unknown tool {call['name']}"
            except Exception as exc:  # noqa: BLE001 - report tool errors to the agent, don't crash
                out = f"Tool error: {exc}"
            results.append(ToolMessage(str(out)[:MAX_CHARS], tool_call_id=call["id"], name=call["name"]))
        steps = state["steps"] + len(results)
        note = f"\n[steps left: {max(0, step_cap - steps)}]"  # lets the model pace itself and finish early
        results = [r.model_copy(update={"content": r.content + note}) for r in results]
        return {"messages": results, "steps": steps}

    def route_tools(state: TriageState) -> str:
        return "force_finish" if state["steps"] >= step_cap else "agent"

    def investigate(state: TriageState):
        nudge = HumanMessage("Investigate first: call search_events (or another tool) to check the evidence "
                             "before you call finish.")
        return {"messages": [nudge], "steps": state["steps"] + 1}  # counted, so the step cap bounds it

    def force_finish(state: TriageState, config):
        reason = ("Step limit reached." if state["steps"] >= step_cap
                  else "You did not call a tool.")
        nudge = HumanMessage(f"{reason} Call the finish tool now with your best verdict.")
        return {"messages": [nudge, ask(finish_llm, [*state["messages"], nudge], config)]}

    def finish(state: TriageState):
        last = state["messages"][-1]
        calls = last.tool_calls if isinstance(last, AIMessage) else []
        finish_call = next((c for c in calls if c["name"] == "finish"), None)
        try:
            args = finish_call["args"] if finish_call else text_finish_args(last)
            if args is None:
                raise ValueError("no finish tool call")
            verdict = Verdict.model_validate(args)
            problem = check_attack(verdict, attack) if attack else None
            if problem and state["finish_attempts"] + 1 >= MAX_FINISH_ATTEMPTS:
                verdict, problem = repair(verdict, attack), None
                if verdict is None:
                    raise ValueError("no real ATT&CK technique IDs")
            if problem:
                raise ValueError(problem)
        except (ValidationError, ValueError) as exc:
            attempts = state["finish_attempts"] + 1
            replies = [ToolMessage(f"Invalid verdict: {exc}. Call finish again with corrected arguments.",
                                   tool_call_id=c["id"], name=c["name"]) for c in calls]
            if attempts >= MAX_FINISH_ATTEMPTS:
                failed = state["incident"].model_copy(update={
                    "status": "failed", "error": f"Invalid verdict after {attempts} attempts: {exc}"})
                return {"incident": failed, "finish_attempts": attempts, "messages": replies}
            return {"finish_attempts": attempts,
                    "messages": replies or [HumanMessage(f"Invalid verdict: {exc}. Call finish.")]}
        acks = [ToolMessage("Verdict recorded." if c is finish_call else "Skipped: finish was called.",
                            tool_call_id=c["id"], name=c["name"]) for c in calls]
        incident = state["incident"].model_copy(update={"verdict": verdict})
        return {"verdict": verdict, "incident": incident, "messages": acks}

    def retry_finish(state: TriageState, config):
        return {"messages": [ask(finish_llm, state["messages"], config)]}

    def route_finish(state: TriageState) -> str:
        if state["verdict"] is not None:
            return "done"
        return END if state["incident"].status == "failed" else "retry"

    g = StateGraph(TriageState)
    g.add_node("agent", agent)
    g.add_node("tools", run_tools)
    g.add_node("force_finish", force_finish)
    g.add_node("investigate", investigate)
    g.add_node("finish", finish)
    g.add_node("retry", retry_finish)
    g.add_edge(START, "agent")
    g.add_conditional_edges("agent", route_agent, ["finish", "tools", "force_finish", "investigate"])
    g.add_edge("investigate", "agent")
    g.add_conditional_edges("tools", route_tools, ["agent", "force_finish"])
    g.add_edge("force_finish", "finish")
    g.add_edge("retry", "finish")
    if extra_nodes:  # Task 7 plugs approve/execute in after a valid verdict
        first = extra_nodes(g)
        g.add_conditional_edges("finish", route_finish, {"done": first, "retry": "retry", END: END})
    else:
        g.add_conditional_edges("finish", route_finish, {"done": END, "retry": "retry", END: END})
    return g.compile(checkpointer=checkpointer)
