from test_graph import VALID

from triage.schemas import Incident, Verdict


def test_run_prints_a_verdict_on_a_cp1252_console(monkeypatch):
    # Live: gpt-oss wrote a non-breaking hyphen (U+2011) in the summary; printing it to a
    # redirected Windows console (cp1252) crashed `triage run` after a valid verdict.
    from typer.testing import CliRunner

    import triage.agent.run as agent_run
    from triage.cli import app

    verdict = Verdict.model_validate({**VALID, "summary": "Registry\u2011based WDigest downgrade."})
    incident = Incident(id="i1", dataset_id="D", alerts=[], detection_miss=False,
                        status="awaiting_approval", verdict=verdict)
    monkeypatch.setattr(agent_run, "run_triage", lambda _id: (incident, {"messages": [], "steps": 3}))
    result = CliRunner(charset="cp1252").invoke(app, ["run", "D"])
    assert result.exit_code == 0, result.output
    assert "TA0005" in result.output
