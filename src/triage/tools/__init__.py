"""The agent's tools, bound to one incident's events."""

import json
from typing import Literal

from langchain_core.tools import BaseTool, tool

from triage.config import get_settings
from triage.schemas import Event
from triage.tools.events import search_events as _search_events
from triage.tools.intel import ThreatIntel
from triage.tools.memory import IncidentMemory
from triage.tools.playbooks import PlaybookIndex


def make_tools(events: list[Event], memory: IncidentMemory, intel: ThreatIntel | None = None,
               playbooks: PlaybookIndex | None = None) -> list[BaseTool]:
    s = get_settings()
    intel = intel or ThreatIntel(s)
    playbooks = playbooks or PlaybookIndex(s.data_dir / "chroma")

    @tool
    def search_events(filters: dict[str, str], group_by: str | None = None, limit: int = 50) -> str:
        """Search this incident's raw Windows events. `filters` maps field name to a case-insensitive
        substring (e.g. {"EventID": "4688", "Image": "powershell"}). Common fields: EventID, Channel,
        Computer, Image, CommandLine, ParentImage, TargetImage, GrantedAccess, TargetObject, User,
        SourceIp, DestinationIp, ScriptBlockText. Use group_by to get top value counts of one field.
        Returns JSON with `total` and `rows` (max 50) or `groups`."""
        return _search_events(events, filters, group_by, limit)

    @tool
    def threat_intel(indicator: str, kind: Literal["ip", "hash", "domain"]) -> str:
        """Look up reputation of an IP, file hash or domain. Private IPs return status "internal"."""
        return json.dumps(intel.lookup(indicator, kind))

    @tool
    def search_playbooks(query: str, k: int = 4) -> str:
        """Search MITRE ATT&CK technique descriptions and incident-response playbooks."""
        return playbooks.search(query, k)

    @tool
    def similar_incidents(query: str, k: int = 3) -> str:
        """Find past incidents similar to a description, with the verdicts given then."""
        return json.dumps(memory.search(query, k))

    return [search_events, threat_intel, search_playbooks, similar_incidents]
