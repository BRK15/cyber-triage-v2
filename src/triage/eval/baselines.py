"""Baselines the agent (system A) is measured against.

S  baseline_sigma_tags      the ATT&CK tags of the Sigma rules that fired (no LLM). The only system that
                            ever sees the tags: an upper bound on what the detection layer alone knows.
C  baseline_fixed_pipeline  Cyber Triage v1's fixed order, ported: intel on every IP, a log summary,
                            playbook search on the alert titles, then one synthesis call. No tool choice.
P  baseline_single_prompt   one LLM call over the alerts and a sample of raw events.
"""

import json
import re
from collections import Counter

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import HumanMessage, SystemMessage, ToolMessage
from pydantic import ValidationError

from triage.agent.attack_check import attack_meta, check_attack, repair
from triage.agent.graph import CONTEXT_CHARS, FINISH_TOOL, _raw_sample, text_finish_args
from triage.config import get_settings
from triage.llm import chain
from triage.schemas import Event, Incident, TechniqueGuess, Verdict

MAX_IPS = 15
SECTION_CHARS = CONTEXT_CHARS // 4
SYNTH_ATTEMPTS = 3
SYSTEM = (
    "You are a SOC analyst triaging a Windows security incident. From the evidence given, decide the "
    "MITRE ATT&CK tactic (TAxxxx), up to 3 techniques (Txxxx or Txxxx.yyy) with confidence 0-1, the "
    "severity, a short summary, the event refs you relied on, and proposed response actions. "
    "Answer only by calling the finish tool."
)
IP_FIELDS = ("SourceIp", "DestinationIp", "IpAddress", "SourceAddress", "DestAddress")


def _technique(tag: str) -> str | None:
    m = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", tag.lower())
    return m.group(1).upper() if m else None


def baseline_sigma_tags(hidden_tags: list[list[str]], meta: dict | None = None) -> Verdict | None:
    """Majority technique across the fired rules' tags, mapped to its ATT&CK tactic. None if untagged."""
    counts = Counter(t for tags in hidden_tags for t in filter(None, map(_technique, tags)))
    if not counts:
        return None
    meta = attack_meta() if meta is None else meta
    total = sum(counts.values())
    top = counts.most_common(3)
    # parent technique carries the tactics when a sub-technique is missing from the bundle
    tactics = (meta.get(top[0][0]) or meta.get(top[0][0].split(".")[0]) or {}).get("tactics", [])
    if not tactics:
        return None
    return Verdict(
        tactic_id=tactics[0],
        techniques=[TechniqueGuess(technique_id=t, confidence=round(n / total, 3)) for t, n in top],
        severity="medium",
        summary=f"Majority ATT&CK tag of {len(hidden_tags)} fired Sigma rule(s).",
        evidence=[],
        actions=[],
    )


def _synthesize(models: list[BaseChatModel], context: str, attack: dict | None = None) -> Verdict | None:
    """One finish-tool call, retried if the verdict fails validation or (with `attack`) the ATT&CK check;
    the last attempt is repaired like the agent's, so every system gets the same output contract."""
    llm = chain(models, lambda m: m.bind_tools([FINISH_TOOL]))
    messages = [SystemMessage(SYSTEM), HumanMessage(context)]
    for attempt in range(SYNTH_ATTEMPTS):
        reply = llm.invoke(messages)
        call = next((c for c in getattr(reply, "tool_calls", None) or [] if c["name"] == "finish"), None)
        try:
            args = call["args"] if call else text_finish_args(reply)
            if args is None:
                raise ValueError("no finish tool call")
            verdict = Verdict.model_validate(args)
            problem = check_attack(verdict, attack) if attack else None
            if problem and attempt == SYNTH_ATTEMPTS - 1:
                return repair(verdict, attack)
            if problem:
                raise ValueError(problem)
            return verdict
        except (ValidationError, ValueError) as exc:
            fix = f"Invalid verdict: {exc}. Call finish again with corrected arguments."
            messages += [reply, ToolMessage(fix, tool_call_id=call["id"], name="finish") if call
                         else HumanMessage(fix)]
    return None


def _alert_lines(incident: Incident) -> str:
    if not incident.alerts:
        return "Sigma alerts: none fired."
    return "Sigma alerts:\n" + "\n".join(
        f"- [{a.level}] {a.title} on {a.host} "
        f"({len(a.event_refs)} events, e.g. {', '.join(a.event_refs[:3])})"
        for a in incident.alerts)


def _ips(events: list[Event]) -> list[str]:
    seen: dict[str, None] = {}
    for e in events:
        for f in IP_FIELDS:
            v = str(e.get(f) or "").strip()
            if v and v not in ("-", "::1", "127.0.0.1", "0.0.0.0"):
                seen.setdefault(v, None)
    return list(seen)[:MAX_IPS]


def _log_summary(events: list[Event]) -> str:
    return json.dumps({
        "events": len(events),
        "hosts": sorted({str(e["Computer"]) for e in events if e.get("Computer")})[:10],
        "EventID_counts": dict(Counter(e.get("EventID") for e in events).most_common(15)),
        "top_images": dict(Counter(str(e["Image"]) for e in events if e.get("Image")).most_common(10)),
        "top_command_lines": [c for c, _ in Counter(str(e["CommandLine"]) for e in events
                                                    if e.get("CommandLine")).most_common(5)],
    })[:SECTION_CHARS]


def baseline_fixed_pipeline(incident: Incident, events: list[Event], models: list[BaseChatModel],
                            intel=None, playbooks=None, attack: dict | None = None) -> Verdict | None:
    """v1's fixed order: intel on every IP, log summary, playbooks on alert titles, one synthesis."""
    if intel is None or playbooks is None:
        from triage.tools.intel import ThreatIntel
        from triage.tools.playbooks import PlaybookIndex
        s = get_settings()
        intel = intel or ThreatIntel(s)
        playbooks = playbooks or PlaybookIndex(s.data_dir / "chroma")

    intel_results = [intel.lookup(ip, "ip") for ip in _ips(events)]
    summary = _log_summary(events)
    titles = "; ".join(dict.fromkeys(a.title for a in incident.alerts)) or "suspicious Windows activity"
    playbook_text = playbooks.search(titles, k=3)

    context = "\n\n".join([
        f"Incident {incident.id} from recording {incident.dataset_id}.",
        _alert_lines(incident),
        "Threat intel on every IP: " + json.dumps(intel_results)[:SECTION_CHARS],
        "Log summary: " + summary,
        "Relevant ATT&CK / playbook context:\n" + str(playbook_text)[:SECTION_CHARS],
    ])
    return _synthesize(models, context, attack)


def baseline_single_prompt(incident: Incident, events: list[Event],
                           models: list[BaseChatModel], attack: dict | None = None) -> Verdict | None:
    """One call over the alerts and a raw-event sample (the sample the agent gets on a detection miss)."""
    context = "\n\n".join([
        f"Incident {incident.id} from recording {incident.dataset_id}, {len(events)} events.",
        _alert_lines(incident),
        "RAW_SAMPLE: " + _raw_sample(events),
    ])
    return _synthesize(models, context, attack)
