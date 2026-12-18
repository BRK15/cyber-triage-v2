"""Eval harness: run systems over a split, score them against ATT&CK labels, write results.

Systems: S (Sigma tags), C (v1 fixed pipeline), P (single prompt), A (agent), A_nomem (agent, empty memory).
Resumable: results.jsonl is append-only; a (system, recording, repeat) row without an error is never re-run.
Leakage guard: on test, memory is cleared, warmed with A's own verdicts on the dev split only, and never
written during the run (the eval graph has no approve/execute nodes, so nothing is closed). On dev,
A runs with empty memory, so a dev recording never sees its own earlier verdict.
"""

import json
import statistics
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from langchain_core.callbacks import get_usage_metadata_callback

from triage.eval.metrics import METRICS, score
from triage.schemas import DatasetLabel, Event, Incident, Verdict
from triage.tools.memory import IncidentMemory

EVAL_RESULTS = Path(__file__).resolve().parents[3] / "eval" / "results"
SYSTEMS = ("S", "C", "P", "A", "A_nomem")
LLM_SYSTEMS = {"C", "P", "A", "A_nomem"}
NAMES = {"S": "Sigma tags", "C": "v1 fixed pipeline", "P": "Single prompt", "A": "Agent",
         "A_nomem": "Agent, no memory"}


@dataclass
class Case:
    dataset_id: str
    incident: Incident
    tags: list[list[str]]  # hidden Sigma ATT&CK tags: only baseline S may read these
    events: list[Event]


Outcome = dict  # {"verdict": Verdict | None, "tool_calls": int, "error": str | None}
System = Callable[[Case, int], Outcome]
Agent = Callable[[Case, IncidentMemory], Outcome]


def load_case(dataset_id: str) -> Case:
    from triage.data.mordor import load_events
    from triage.detect.sigma import incident_from_events

    events = load_events(dataset_id)
    incident, tags = incident_from_events(dataset_id, events)
    return Case(dataset_id, incident, tags, events)


def real_agent(models) -> Agent:
    """System A without the human: the graph ends at the verdict (approval auto-skipped)."""
    from triage.agent.attack_check import attack_meta
    from triage.agent.graph import build_graph, initial_state
    from triage.config import get_settings
    from triage.llm import tracing_callbacks
    from triage.tools import make_tools

    def run(case: Case, memory: IncidentMemory) -> Outcome:
        graph = build_graph(models, make_tools(case.events, memory), step_cap=get_settings().step_cap,
                            attack=attack_meta(), min_tool_calls=1)
        state = graph.invoke(initial_state(case.incident, case.events),
                             {"recursion_limit": 100, "callbacks": tracing_callbacks(),
                              "run_name": "eval-agent"})
        return {"verdict": state["verdict"], "tool_calls": state["steps"], "error": state["incident"].error}

    return run


def baseline_registry(models) -> dict[str, System]:
    from triage.agent.attack_check import attack_meta
    from triage.eval.baselines import (
        _ips,
        baseline_fixed_pipeline,
        baseline_sigma_tags,
        baseline_single_prompt,
    )

    return {
        "S": lambda c, r: {"verdict": baseline_sigma_tags(c.tags), "tool_calls": 0},
        "C": lambda c, r: {"verdict": baseline_fixed_pipeline(c.incident, c.events, models,
                                                              attack=attack_meta()),
                           "tool_calls": len(_ips(c.events)) + 2},
        "P": lambda c, r: {"verdict": baseline_single_prompt(c.incident, c.events, models,
                                                             attack=attack_meta()),
                           "tool_calls": 0},
    }


def _read(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line] \
        if path.exists() else []


def _append(path: Path, row: dict) -> None:
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(row) + "\n")


def warm_memory(memory: IncidentMemory, dev_ids: list[str], agent: Agent, load: Callable[[str], Case],
                marker: Path) -> None:
    """Clear memory once per run, then add A's own verdict for every dev recording (resumable)."""
    done: list[str] = json.loads(marker.read_text()) if marker.exists() else []
    if not marker.exists():
        memory.clear()
        marker.write_text("[]")
    for dataset_id in dev_ids:
        if dataset_id in done:
            continue
        try:
            verdict = agent(load(dataset_id), memory).get("verdict")
        except Exception:  # noqa: BLE001 - a failed warm-up incident is retried on the next run
            continue
        if verdict is not None:
            memory.add(dataset_id, verdict.summary, verdict)
        done.append(dataset_id)
        marker.write_text(json.dumps(done))


def warm_from_run(memory: IncidentMemory, dev_ids: list[str], run_dir: Path) -> None:
    """Fill memory from a finished full-dev run's A verdicts instead of re-running the agent on dev."""
    rows = {r["dataset_id"]: r for r in _read(run_dir / "results.jsonl")
            if r["system"] == "A" and not r.get("transient")}
    missing = [d for d in dev_ids if d not in rows]
    if missing:
        raise ValueError(f"{run_dir.name} has no final A result for dev recordings: {', '.join(missing)}")
    memory.clear()
    for dataset_id in dev_ids:
        if verdict := rows[dataset_id].get("verdict"):
            memory.add(dataset_id, verdict["summary"], Verdict.model_validate(verdict))


def _tokens(usage: dict) -> tuple[int, int]:
    return (sum(u.get("input_tokens", 0) for u in usage.values()),
            sum(u.get("output_tokens", 0) for u in usage.values()))


def run_eval(split: str, systems: list[str], repeats: int = 1, subset: int | None = None, *,
             model: str = "default", run_id: str | None = None, out_root: Path = EVAL_RESULTS,
             labels: list[DatasetLabel] | None = None, split_ids: dict | None = None,
             load_case: Callable[[str], Case] = load_case, registry: dict[str, System] | None = None,
             agent: Agent | None = None, memory: IncidentMemory | None = None,
             empty_memory: IncidentMemory | None = None, models=None, chart: bool = True,
             warm_from: Path | None = None, log: Callable[[str], None] = lambda _: None) -> Path:
    """Run `systems` over `split` (first `subset` recordings) `repeats` times. Returns the run directory.

    On test, A's memory is warmed with its dev verdicts: read from `warm_from` (a finished full-dev run
    with the same model and prompt) when given, else by running the agent on every dev recording.
    """
    if labels is None or split_ids is None:
        from triage.data.mordor import get_split, list_datasets
        labels = labels or list_datasets()
        split_ids = split_ids or get_split()
    by_id = {lab.dataset_id: lab for lab in labels}
    ids = split_ids[split][:subset] if subset else split_ids[split]
    out = out_root / (run_id or f"{split}-{model}")
    out.mkdir(parents=True, exist_ok=True)
    results = out / "results.jsonl"

    def get_models():
        nonlocal models
        if models is None:
            from triage.llm import get_chat_models
            models = get_chat_models()
        return models

    registry = dict(registry or {})
    for s in set(systems) & {"S", "C", "P"} - set(registry):
        registry[s] = baseline_registry(get_models())[s]
    if {"A", "A_nomem"} & set(systems):
        agent = agent or real_agent(get_models())
        if memory is None or empty_memory is None:
            from triage.config import get_settings
            # Per-run memory: never the dashboard's data/memory (an eval would wipe it, and dashboard
            # decisions on test recordings would leak into a resumed run).
            memory = memory or IncidentMemory(out / "memory")
            empty_memory = empty_memory or IncidentMemory(get_settings().data_dir / "memory_empty")
        empty_memory.clear()
        if split != "test":
            memory = empty_memory  # dev verdicts in memory would leak each dev recording's own answer
        elif "A" in systems and warm_from is not None:
            log(f"warming memory from {warm_from.name} ({len(split_ids['dev'])} dev verdicts)")
            warm_from_run(memory, split_ids["dev"], warm_from)
        elif "A" in systems:
            log(f"warming memory on {len(split_ids['dev'])} dev recordings")
            warm_memory(memory, split_ids["dev"], agent, load_case, out / "memory_warm.json")
        registry.setdefault("A", lambda c, r: agent(c, memory))
        registry.setdefault("A_nomem", lambda c, r: agent(c, empty_memory))

    # Only crashes (rate limits, network) are retried on resume. A model's own failure (no valid verdict)
    # is a final answer for every system, so no system gets extra attempts.
    done = {(r["system"], r["dataset_id"], r["repeat"]) for r in _read(results) if not r.get("transient")}
    model_name = model
    for rep in range(repeats):
        for dataset_id in ids:
            todo = [s for s in systems if (s, dataset_id, rep) not in done]
            if not todo:
                continue
            try:
                case = load_case(dataset_id)
            except Exception as exc:  # noqa: BLE001 - e.g. a recording that is gone upstream
                for s in todo:
                    _append(results, {"system": s, "dataset_id": dataset_id, "repeat": rep, "skipped": True,
                                      "error": f"unavailable: {str(exc)[:200]}"})
                continue
            for s in todo:
                start = time.perf_counter()
                with get_usage_metadata_callback() as cb:
                    try:
                        outcome = registry[s](case, rep)
                    except Exception as exc:  # noqa: BLE001 - recorded as a failed row, retried on resume
                        error = f"{type(exc).__name__}: {exc}"[:300]
                        outcome = {"verdict": None, "tool_calls": 0, "error": error, "transient": True}
                verdict: Verdict | None = outcome.get("verdict")
                tokens_in, tokens_out = _tokens(cb.usage_metadata)
                row = {"system": s, "dataset_id": dataset_id, "repeat": rep, "model": model_name,
                       "latency_s": round(time.perf_counter() - start, 2),
                       "tool_calls": outcome.get("tool_calls", 0),
                       "tokens_in": tokens_in, "tokens_out": tokens_out, "error": outcome.get("error"),
                       **({"transient": True} if outcome.get("transient") else {}),
                       "verdict": verdict.model_dump() if verdict else None,
                       **score(verdict, by_id[dataset_id])}
                _append(results, row)
                log(f"{s:8} {dataset_id} r{rep}: tactic_ok={row['tactic_ok']} "
                    f"top3={row['tech_top3_lenient']} {row['latency_s']}s {row['error'] or ''}")

    summary = summarize(_read(results), systems)
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (out / "summary.md").write_text(summary_markdown(summary, split, model_name, out.name), encoding="utf-8")
    if chart and summary:
        write_chart(summary, out / "chart.png")
    return out


def summarize(rows: list[dict], systems: list[str]) -> dict[str, dict]:
    """Latest row per (system, recording, repeat); skipped recordings are excluded from every mean."""
    latest = {(r["system"], r["dataset_id"], r["repeat"]): r for r in rows}
    out: dict[str, dict] = {}
    for s in systems:
        mine = [r for r in latest.values() if r["system"] == s and not r.get("skipped")]
        if not mine:
            continue
        stats = {"n": len(mine), **{_metric_name(m): _mean(mine, m) for m in METRICS},
                 "errors": sum(1 for r in mine if r.get("error")),
                 **{k: _mean(mine, k) for k in ("tool_calls", "tokens_in", "tokens_out", "latency_s")}}
        reps = sorted({r["repeat"] for r in mine})
        if len(reps) > 1:
            per_rep = [_mean([r for r in mine if r["repeat"] == k], "tactic_ok") for k in reps]
            stats["tactic_acc_sd"] = round(statistics.stdev(per_rep), 3)
        out[s] = stats
    return out


def _mean(rows: list[dict], key: str) -> float:
    return round(statistics.fmean(float(r.get(key) or 0) for r in rows), 3)


def _metric_name(m: str) -> str:
    return "tactic_acc" if m == "tactic_ok" else m


def summary_markdown(summary: dict, split: str, model: str, run_id: str) -> str:
    cols = ["tactic_acc", "tech_top1_strict", "tech_top3_strict", "tech_top1_lenient", "tech_top3_lenient",
            "tool_calls", "tokens_in", "latency_s", "errors", "n"]
    pct = {"tactic_acc", "tech_top1_strict", "tech_top3_strict", "tech_top1_lenient", "tech_top3_lenient"}
    lines = [f"# Eval results: `{run_id}`", "",
             f"Split: **{split}** · model: **{model}** · systems run on the same recordings.", "",
             "| System | " + " | ".join(cols) + " |", "|---|" + "---:|" * len(cols)]
    for s, st in summary.items():
        cells = [f"{st[c] * 100:.1f}%" if c in pct else str(st.get(c, "")) for c in cols]
        lines.append(f"| {s} ({NAMES.get(s, s)}) | " + " | ".join(cells) + " |")
    lines += ["", "Lenient technique match accepts a parent for a sub-technique and vice versa, "
              "never a sibling (T1003 matches T1003.001). "
              "S reads the Sigma rules' ATT&CK tags; no other system sees them."]
    return "\n".join(lines) + "\n"


# Chart colours: dataviz reference palette slots 1-2 (blue, orange), validated on a white surface
# (CVD ΔE 26.6, normal ΔE 35.2). Orange is under 3:1 contrast, so every bar carries a value label.
SERIES = [("tactic_acc", "Tactic accuracy", "#257de0"),
          ("tech_top3_lenient", "Technique top-3 (lenient)", "#f47230")]
INK, INK_2, GRID = "#1f1f1f", "#5c5c5c", "#e6e6e6"


def write_chart(summary: dict, path: Path) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    systems = list(summary)
    fig, ax = plt.subplots(figsize=(max(7.0, 1.7 * len(systems) + 2.5), 4.4), dpi=160)
    width = 0.38
    for i, (key, label, color) in enumerate(SERIES):
        xs = [x + (i - 0.5) * (width + 0.02) for x in range(len(systems))]  # 2% gap between the pair
        vals = [summary[s][key] * 100 for s in systems]
        bars = ax.bar(xs, vals, width, color=color, label=label, zorder=2)
        for b, v in zip(bars, vals, strict=True):
            ax.text(b.get_x() + b.get_width() / 2, v + 1.2, f"{v:.0f}%", ha="center", va="bottom",
                    fontsize=8, color=INK)
    ax.set_xticks(range(len(systems)), [f"{s}\n{NAMES.get(s, s)}" for s in systems], color=INK, fontsize=9)
    ax.set_ylim(0, 108)
    ax.set_xlim(-0.75, max(len(systems), 3) - 0.25)  # keep bars slim when few systems ran
    ax.set_ylabel("% of test recordings", color=INK_2, fontsize=9)
    ax.yaxis.grid(True, color=GRID, linewidth=0.8, zorder=0)
    ax.tick_params(axis="y", colors=INK_2, labelsize=8)
    ax.tick_params(axis="x", length=0)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.legend(frameon=False, fontsize=9, loc="lower left", bbox_to_anchor=(0, 1.0), ncols=2, labelcolor=INK)
    ax.set_title("Cyber Triage v2: ATT&CK accuracy by system", loc="left", fontsize=11, color=INK, pad=30)
    fig.tight_layout()
    fig.savefig(path, facecolor="white")
    plt.close(fig)
