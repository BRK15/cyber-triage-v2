import json

from test_graph import VALID

from triage.schemas import Incident, Verdict


def test_rerecording_a_demo_starts_a_fresh_conversation(tmp_path, monkeypatch):
    # A fixed thread id made a second recording append to the first one's checkpointed conversation.
    import triage.agent.run as agent_run
    from triage.cli import _record_demo

    seen = []

    def fake_run(placeholder: Incident, on_step):
        seen.append(placeholder.id)
        on_step({"tool": "sigma", "args": {}, "summary": "1 alert"})
        return placeholder.model_copy(update={"verdict": Verdict.model_validate(VALID),
                                              "status": "awaiting_approval"})

    monkeypatch.setattr(agent_run, "run_triage_streaming", fake_run)
    monkeypatch.chdir(tmp_path)
    _record_demo("SDWIN-X")
    _record_demo("SDWIN-X")
    assert len(set(seen)) == 2  # a fresh thread each time
    saved = json.loads((tmp_path / "demo" / "SDWIN-X.json").read_text())
    assert saved["incident"]["id"] == "demo-sdwin-x"  # the demo id shown in the UI stays stable
