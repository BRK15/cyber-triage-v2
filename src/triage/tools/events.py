"""search_events: let the agent query a recording's events without flooding its context."""

import json
from collections import Counter

from triage.schemas import Event

MAX_ROWS = 50
MAX_GROUPS = 20
MAX_CHARS = 4000
MAX_FIELD = 300
DROP_FIELDS = {"Message", "message", "@timestamp", "provider_guid", "ProviderGuid", "Keywords",
               "opcode", "task", "Task", "version", "thread_id", "type", "host", "level", "Level"}


def _matches(ev: Event, filters: dict[str, str]) -> bool:
    for field, value in filters.items():
        if value.lower() not in str(ev.get(field, "")).lower():
            return False
    return True


def _slim(ev: Event) -> dict:
    return {k: (str(v)[:MAX_FIELD] if isinstance(v, str) else v)
            for k, v in ev.items() if k not in DROP_FIELDS and v not in ("", None, "-")}


def search_events(events: list[Event], filters: dict[str, str], group_by: str | None = None,
                  limit: int = MAX_ROWS) -> str:
    """Filter events (case-insensitive substring per field) and return JSON under MAX_CHARS.

    With group_by, returns the top value counts of that field instead of rows.
    """
    hits = [ev for ev in events if _matches(ev, filters)]
    if group_by:
        counts = Counter(str(ev.get(group_by, "")) for ev in hits).most_common(MAX_GROUPS)
        return json.dumps({"total": len(hits), "groups": [{"value": v[:MAX_FIELD], "count": c}
                                                           for v, c in counts]})[:MAX_CHARS]

    rows = [_slim(ev) for ev in hits[: min(limit, MAX_ROWS)]]
    out = json.dumps({"total": len(hits), "rows": rows})
    while len(out) > MAX_CHARS and rows:  # shrink rows, keep valid JSON
        rows.pop()
        out = json.dumps({"total": len(hits), "rows": rows, "truncated": True})
    return out
