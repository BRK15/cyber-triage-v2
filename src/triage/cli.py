"""`triage` command-line interface."""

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


@datasets_app.command("fetch")
def datasets_fetch(dataset_id: str) -> None:
    """Download and normalise one recording."""
    events = mordor.load_events(dataset_id)
    typer.echo(f"{dataset_id}: {len(events)} events")
