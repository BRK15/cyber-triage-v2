"""Tell n8n an incident is waiting for approval (n8n then messages Telegram)."""

import logging

import httpx

from triage.schemas import Incident

log = logging.getLogger(__name__)


def make_notifier(webhook_url: str):
    def notify_awaiting(incident: Incident) -> None:
        if not webhook_url or incident.verdict is None:
            return
        v = incident.verdict
        payload = {"incident_id": incident.id, "dataset_id": incident.dataset_id,
                   "tactic_id": v.tactic_id, "techniques": [t.technique_id for t in v.techniques],
                   "severity": v.severity, "summary": v.summary,
                   "actions": [a.model_dump() for a in v.actions]}
        try:
            httpx.post(webhook_url, json=payload, timeout=10).raise_for_status()
        except httpx.HTTPError as exc:
            log.warning("n8n notify failed for %s: %s", incident.id, exc)

    return notify_awaiting
