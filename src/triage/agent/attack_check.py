"""ATT&CK sanity checks for a verdict, shared by the agent and the LLM baselines (same output contract).

Small models often describe the behaviour correctly but write a technique ID that does not exist, or a
tactic that the chosen technique does not belong to. `check_attack` explains the problem so the model can
retry; `repair` is the last-attempt fallback that keeps the verdict instead of failing the incident.
"""

import json
from functools import lru_cache

from triage.config import get_settings
from triage.schemas import Verdict


@lru_cache
def attack_meta() -> dict:
    """technique id -> {name, tactics}; written by scripts/build_index.py from the ATT&CK STIX bundle."""
    return json.loads((get_settings().data_dir / "attack_techniques.json").read_text(encoding="utf-8"))


def check_attack(verdict: Verdict, attack: dict) -> str | None:
    """None if consistent with ATT&CK, else a message telling the model what to fix."""
    ids = [t.technique_id for t in verdict.techniques]
    unknown = [i for i in ids if i not in attack]
    if unknown:
        return (f"Unknown ATT&CK technique IDs: {', '.join(unknown)}. Use only real IDs; "
                "search_playbooks returns valid ones.")
    top = attack[ids[0]]
    if verdict.tactic_id not in top["tactics"]:
        return (f"tactic_id {verdict.tactic_id} does not match your top technique {ids[0]} ({top['name']}), "
                f"whose tactics are {', '.join(top['tactics'])}. Use one of those, or rethink the technique.")
    return None


def repair(verdict: Verdict, attack: dict) -> Verdict | None:
    """Drop unknown techniques and align the tactic with the top technique; None if nothing real is left."""
    known = [t for t in verdict.techniques if t.technique_id in attack]
    if not known:
        return None
    tactics = attack[known[0].technique_id]["tactics"]
    tactic = verdict.tactic_id if verdict.tactic_id in tactics else tactics[0]
    return verdict.model_copy(update={"techniques": known, "tactic_id": tactic})
