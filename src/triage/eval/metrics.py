"""Score a verdict against a recording's ATT&CK labels."""

from triage.schemas import DatasetLabel, Verdict

METRICS = ("tactic_ok", "tech_top1_strict", "tech_top3_strict", "tech_top1_lenient", "tech_top3_lenient")


def _parent(technique_id: str) -> str:
    return technique_id.split(".")[0]


def score(pred: Verdict | None, label: DatasetLabel) -> dict[str, bool]:
    """tactic_ok: predicted tactic is any labelled tactic. Strict technique match is the exact id;
    lenient accepts a parent for its sub-technique and vice versa
    (T1003 ≡ T1003.001), never a sibling (T1003.006 ≠ T1003.001).
    No verdict scores all False."""
    if pred is None:
        return dict.fromkeys(METRICS, False)
    preds = [t.technique_id for t in pred.techniques]  # already sorted by confidence
    strict = set(label.techniques)

    def lenient(p: str) -> bool:
        return any(p == t or p == _parent(t) or _parent(p) == t for t in label.techniques)

    return {
        "tactic_ok": pred.tactic_id in label.tactics,
        "tech_top1_strict": preds[0] in strict,
        "tech_top3_strict": any(p in strict for p in preds[:3]),
        "tech_top1_lenient": lenient(preds[0]),
        "tech_top3_lenient": any(lenient(p) for p in preds[:3]),
    }
