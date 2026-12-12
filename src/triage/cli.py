"""`triage` command-line interface."""

import json

import typer

from triage.data import mordor

app = typer.Typer(no_args_is_help=True)
datasets_app = typer.Typer(no_args_is_help=True, help="Mordor recordings.")
app.add_typer(datasets_app, name="datasets")


@datasets_app.command("list")
def datasets_list() -> None:
    """List Windows recordings with ATT&CK labels."""
    labels = mordor.list_datasets()
    split = mordor.make_split([d.dataset_id for d in labels])
    typer.echo(f"{len(labels)} recordings ({len(split['dev'])} dev / {len(split['test'])} test)")
    for d in labels[:5]:
        typer.echo(f"  {d.dataset_id}  {','.join(d.techniques):<12} {d.title}")


@app.command("run")
def run(dataset_id: str) -> None:
    """Triage one recording with the live agent and print the verdict."""
    from triage.agent.run import run_triage

    incident, state = run_triage(dataset_id)
    for m in state["messages"]:
        for call in getattr(m, "tool_calls", []) or []:
            typer.echo(f"  -> {call['name']}({json.dumps(call['args'])[:120]})")
    typer.echo(f"status: {incident.status}  steps: {state['steps']}")
    typer.echo(incident.verdict.model_dump_json(indent=2) if incident.verdict else f"error: {incident.error}")


@app.command("eval")
def eval_cmd(
    split: str = typer.Option("test", help="dev or test"),
    systems: str = typer.Option("S,C,P,A,A_nomem", help="Comma-separated: S, C, P, A, A_nomem"),
    repeats: int = typer.Option(1, min=1),
    subset: int = typer.Option(None, help="Only the first N recordings of the split"),
    model: str = typer.Option("default", help="groq, gemini, ollama, or default (LLM_CHAIN order)"),
    run_id: str = typer.Option(None, help="Results folder; reuse it to resume. Default: {split}-{model}"),
) -> None:
    """Score systems against ATT&CK labels; writes eval/results/{run_id}/. Safe to re-run: resumes."""
    from triage.config import get_settings
    from triage.eval.run import SYSTEMS, run_eval
    from triage.llm import get_chat_models

    chosen = [s.strip() for s in systems.split(",") if s.strip()]
    unknown = set(chosen) - set(SYSTEMS)
    if unknown or split not in ("dev", "test"):
        raise typer.BadParameter(f"unknown systems {sorted(unknown)} or split {split!r}")
    s = get_settings()
    settings = s if model == "default" else s.model_copy(update={"llm_chain": [model]})
    models = get_chat_models(settings) if set(chosen) - {"S"} else None
    name = model if model != "default" else "+".join(settings.llm_chain)
    out = run_eval(split, chosen, repeats=repeats, subset=subset, model=name, run_id=run_id, models=models,
                   log=typer.echo)
    typer.echo((out / "summary.md").read_text(encoding="utf-8"))
    typer.echo(f"results: {out}")


@datasets_app.command("fetch")
def datasets_fetch(dataset_id: str) -> None:
    """Download and normalise one recording."""
    events = mordor.load_events(dataset_id)
    typer.echo(f"{dataset_id}: {len(events)} events")
