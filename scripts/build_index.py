"""Build the playbook RAG index: MITRE ATT&CK Enterprise techniques + v1 response playbooks.

Also writes data/attack_techniques.json (technique id -> name, tactic ids) used by baseline S.
"""

import json
import re
from pathlib import Path

import httpx

from triage.config import get_settings
from triage.tools.playbooks import PlaybookIndex

STIX_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
            "enterprise-attack/enterprise-attack.json")
V1_PLAYBOOKS = Path("playbooks/v1_incident_response_playbooks.txt")


def load_stix(data_dir: Path) -> dict:
    path = data_dir / "enterprise-attack.json"
    if not path.exists():
        path.write_bytes(httpx.get(STIX_URL, timeout=300, follow_redirects=True).raise_for_status().content)
    return json.loads(path.read_text(encoding="utf-8"))


def attack_docs(stix: dict) -> tuple[list[tuple[str, str]], dict]:
    objs = stix["objects"]
    tactic_ids = {o["x_mitre_shortname"]: o["external_references"][0]["external_id"]
                  for o in objs if o["type"] == "x-mitre-tactic"}
    docs, meta = [], {}
    for o in objs:
        if o["type"] != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ref = next(r for r in o["external_references"] if r.get("source_name") == "mitre-attack")
        tid = ref["external_id"]
        tactics = [tactic_ids[p["phase_name"]] for p in o.get("kill_chain_phases", [])
                   if p.get("kill_chain_name") == "mitre-attack" and p["phase_name"] in tactic_ids]
        desc = re.sub(r"\(Citation:[^)]*\)", "", o.get("description", ""))
        detection = o.get("x_mitre_detection", "")
        text = f"{tid} {o['name']}. Tactics: {', '.join(tactics)}.\n{desc}\nDetection: {detection}"
        docs.append((tid, text))
        meta[tid] = {"name": o["name"], "tactics": tactics}
    return docs, meta


def playbook_docs() -> list[tuple[str, str]]:
    sections = re.split(r"=+\nPLAYBOOK \d+: ", V1_PLAYBOOKS.read_text(encoding="utf-8"))[1:]
    docs = []
    for sec in sections:
        title = sec.split("\n", 1)[0].strip()
        docs.append((f"playbook:{title.lower().replace(' ', '-')}", "Playbook: " + sec.replace("=", "")))
    return docs


def main() -> None:
    data_dir = get_settings().data_dir
    stix = load_stix(data_dir)
    docs, meta = attack_docs(stix)
    (data_dir / "attack_techniques.json").write_text(json.dumps(meta, indent=1))
    docs += playbook_docs()
    index = PlaybookIndex(data_dir / "chroma")
    index.add_documents(docs)
    print(f"indexed {index.count()} docs ({len(meta)} ATT&CK techniques)")


if __name__ == "__main__":
    main()
