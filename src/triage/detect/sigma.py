"""Sigma detection: raw events in, alerts out.

ATT&CK tags on the fired rules are stripped from the alerts so the agent cannot read the
answer off the rule. They are returned separately, for baseline S only.
"""

import uuid
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path

from sigma.cli.events.evtx import windows_logsource
from sigma.collection import SigmaCollection
from sigma.matching import Event as SigmaEvent
from sigma.matching import SigmaMatcher

from triage.config import get_settings
from triage.data.mordor import load_events
from triage.schemas import Alert, Event, Incident

DROPPED_LEVELS = {"informational"}


def default_rules_dir() -> Path:
    return get_settings().data_dir / "sigma" / "rules" / "windows"


@lru_cache(maxsize=4)
def _matcher(rules_dir: Path) -> SigmaMatcher:
    paths = sorted(rules_dir.rglob("*.yml"))
    collection = SigmaCollection.load_ruleset(paths, collect_errors=True)
    return SigmaMatcher(collection, collect_errors=True)


def _level(rule) -> str:
    return rule.level.name.lower() if rule.level else "unknown"


def detect(events: list[Event], rules_dir: Path | None = None) -> tuple[list[Alert], list[list[str]]]:
    """Run Sigma rules over events. Returns alerts and, in parallel, each alert's hidden tags."""
    matcher = _matcher(Path(rules_dir or default_rules_dir()))
    now = datetime.now(UTC)
    merged: dict[tuple[str, str], Alert] = {}
    tags: dict[tuple[str, str], list[str]] = {}

    for ev in events:
        sigma_event = SigmaEvent(timestamp=now, logsource=windows_logsource(ev), data=ev)
        for match in matcher.match(sigma_event):
            rule = match.rule
            level = _level(rule)
            if level in DROPPED_LEVELS:
                continue
            key = (str(rule.id or rule.title), ev.get("Computer", ""))
            if key not in merged:
                merged[key] = Alert(
                    rule_id=key[0], title=rule.title, level=level, host=key[1], event_refs=[]
                )
                tags[key] = [str(t) for t in rule.tags if str(t).startswith("attack.t")]
            merged[key].event_refs.append(ev["ref"])

    keys = list(merged)
    return [merged[k] for k in keys], [tags[k] for k in keys]


def incident_from_events(
    dataset_id: str, events: list[Event], rules_dir: Path | None = None
) -> tuple[Incident, list[list[str]]]:
    alerts, tags = detect(events, rules_dir)
    incident = Incident(
        id=uuid.uuid4().hex[:12],
        dataset_id=dataset_id,
        alerts=alerts,
        detection_miss=not alerts,
        status="running",
    )
    return incident, tags


def build_incident(dataset_id: str) -> tuple[Incident, list[list[str]]]:
    return incident_from_events(dataset_id, load_events(dataset_id))
