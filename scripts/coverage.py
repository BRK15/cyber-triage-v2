"""Run Sigma over every Mordor recording and report detection coverage.

Writes eval/coverage.md (human-readable) and eval/coverage.json (per recording).
Resumable: recordings already in coverage.json are skipped.
"""

import json
import time
from collections import defaultdict
from pathlib import Path

from triage.data.mordor import list_datasets, load_events
from triage.detect.sigma import detect

OUT_JSON = Path("eval/coverage.json")
OUT_MD = Path("eval/coverage.md")

TACTIC_NAMES = {
    "TA0001": "Initial Access", "TA0002": "Execution", "TA0003": "Persistence",
    "TA0004": "Privilege Escalation", "TA0005": "Defense Evasion", "TA0006": "Credential Access",
    "TA0007": "Discovery", "TA0008": "Lateral Movement", "TA0009": "Collection",
    "TA0010": "Exfiltration", "TA0011": "Command and Control", "TA0040": "Impact",
}


def main() -> None:
    done = json.loads(OUT_JSON.read_text()) if OUT_JSON.exists() else {}
    labels = list_datasets()
    for i, label in enumerate(labels, 1):
        if label.dataset_id in done and not done[label.dataset_id]["error"]:
            continue
        t = time.time()
        try:
            events = load_events(label.dataset_id)
            alerts, _ = detect(events)
            done[label.dataset_id] = {
                "events": len(events),
                "alerts": len(alerts),
                "rules": sorted({a.title for a in alerts}),
                "tactics": label.tactics,
                "error": None,
            }
        except Exception as exc:  # noqa: BLE001 - keep going; failure is reported
            done[label.dataset_id] = {"events": 0, "alerts": 0, "rules": [],
                                      "tactics": label.tactics, "error": repr(exc)[:200]}
        print(f"[{i}/{len(labels)}] {label.dataset_id} alerts={done[label.dataset_id]['alerts']} "
              f"({time.time() - t:.0f}s)", flush=True)
        OUT_JSON.write_text(json.dumps(done, indent=1))
    write_markdown(done)


def write_markdown(done: dict) -> None:
    ok = {k: v for k, v in done.items() if not v["error"]}
    caught = sum(1 for v in ok.values() if v["alerts"])
    per_tactic = defaultdict(lambda: [0, 0])
    for v in ok.values():
        for ta in v["tactics"]:
            per_tactic[ta][1] += 1
            per_tactic[ta][0] += bool(v["alerts"])
    lines = [
        "# Sigma detection coverage on Mordor",
        "",
        f"**Sigma caught {caught}/{len(ok)} recordings** (at least one non-informational alert).",
        f"Recordings that failed to load: {len(done) - len(ok)}.",
        "",
        "| Tactic | Caught | Total |",
        "|---|---|---|",
    ]
    for ta in sorted(per_tactic):
        c, n = per_tactic[ta]
        lines.append(f"| {ta} {TACTIC_NAMES.get(ta, '')} | {c} | {n} |")
    lines += ["", "Recordings with no alerts are triaged from a raw-event sample (design §6.1)."]
    OUT_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Sigma caught {caught}/{len(ok)}")


if __name__ == "__main__":
    main()
