"""Turn a raw Mordor event into one flat dict, whatever layout it was recorded in.

Mordor has two layouts:
- old winlogbeat 6.x: fields nested under `event_data`, metadata in snake_case
  (`event_id`, `log_name`, `computer_name`, `record_number`).
- newer flat layout: everything top level (`EventID`, `Channel`, `Hostname`), no record id.
"""

from typing import Any

from triage.schemas import Event


def normalize_event(raw: dict[str, Any], dataset_id: str, line_no: int) -> Event:
    if "event_data" in raw or "event_id" in raw:
        return _from_winlogbeat(raw, dataset_id, line_no)
    return _from_flat(raw, dataset_id, line_no)


def _from_winlogbeat(raw: dict[str, Any], dataset_id: str, line_no: int) -> Event:
    ev: Event = {k: v for k, v in raw.items() if k not in ("event_data", "@metadata", "beat")}
    ev.update(raw.get("event_data") or {})
    ev["EventID"] = int(raw.get("event_id", 0))
    ev["Channel"] = raw.get("log_name", "")
    ev["Computer"] = raw.get("computer_name", "")
    ev["ts"] = raw.get("@timestamp", "")
    record = raw.get("record_number")
    ev["ref"] = f"{dataset_id}:{record if record is not None else line_no}"
    return ev


def _from_flat(raw: dict[str, Any], dataset_id: str, line_no: int) -> Event:
    ev: Event = dict(raw)
    ev["EventID"] = int(raw.get("EventID", 0))
    ev["Channel"] = raw.get("Channel", "")
    ev["Computer"] = raw.get("Hostname") or raw.get("Computer", "")
    ev["ts"] = raw.get("@timestamp") or raw.get("TimeCreated", "")
    ev["ref"] = f"{dataset_id}:{line_no}"
    return ev
