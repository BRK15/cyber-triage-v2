import pytest
from fastapi.testclient import TestClient
from test_graph import VALID

from triage.api.main import create_app
from triage.api.store import IncidentStore
from triage.schemas import DatasetLabel, Incident, Verdict


class FakeRunner:
    """Stands in for the agent: emits one step, then pauses for approval (or fails)."""

    def __init__(self, fail=False):
        self.fail = fail

    def __call__(self, incident: Incident, on_step):
        if self.fail:
            raise RuntimeError("LLM provider exploded")
        on_step({"tool": "search_events", "args": {"filters": {"EventID": "13"}}, "summary": "3 events"})
        return incident.model_copy(update={"status": "awaiting_approval",
                                           "verdict": Verdict.model_validate(VALID)})


class FakeResumer:
    def __init__(self):
        self.calls = []

    def __call__(self, incident_id, decision):
        self.calls.append((incident_id, decision))
        return "closed"


@pytest.fixture
def make_client(tmp_path):
    def _make(runner=None, notifier=None, eval_dir=None, demo=None, create_limit_s=None, resumer=None):
        resumer = resumer or FakeResumer()
        app = create_app(
            store=IncidentStore(tmp_path / "incidents.sqlite"),
            runner=runner or FakeRunner(),
            resumer=resumer,
            notifier=notifier or (lambda incident: None),
            datasets=lambda: [DatasetLabel(dataset_id="D1", title="Test", techniques=["T1112"],
                                           tactics=["TA0005"])],
            eval_dir=eval_dir,
            demo=demo,
            create_limit_s=create_limit_s,
        )
        return TestClient(app), resumer
    return _make


def test_health(make_client):
    client, _ = make_client()
    assert client.get("/health").json() == {"status": "ok"}


def test_create_then_awaiting_approval(make_client):
    client, _ = make_client()
    resp = client.post("/incidents", json={"dataset_id": "D1"})
    assert resp.status_code == 202
    body = client.get(f"/incidents/{resp.json()['id']}").json()
    assert body["status"] == "awaiting_approval"
    assert body["verdict"]["tactic_id"] == "TA0005"
    assert body["steps"][0]["tool"] == "search_events"
    assert [i["id"] for i in client.get("/incidents").json()] == [resp.json()["id"]]


def test_unknown_dataset_404(make_client):
    client, _ = make_client()
    assert client.post("/incidents", json={"dataset_id": "nope"}).status_code == 404


def test_decision_twice_returns_409_and_actions_once(make_client):
    client, resumer = make_client()
    iid = client.post("/incidents", json={"dataset_id": "D1"}).json()["id"]
    first = client.post(f"/incidents/{iid}/decision", json={"approved": True, "channel": "dashboard"})
    second = client.post(f"/incidents/{iid}/decision", json={"approved": True, "channel": "telegram"})
    assert first.status_code == 200
    assert first.json()["status"] == "closed"
    assert second.status_code == 409
    assert len(resumer.calls) == 1


def test_decision_unknown_404(make_client):
    client, _ = make_client()
    resp = client.post("/incidents/nope/decision", json={"approved": True, "channel": "dashboard"})
    assert resp.status_code == 404


def test_failed_triage_not_500(make_client):
    client, _ = make_client(runner=FakeRunner(fail=True))
    iid = client.post("/incidents", json={"dataset_id": "D1"}).json()["id"]
    body = client.get(f"/incidents/{iid}")
    assert body.status_code == 200
    assert body.json()["status"] == "failed"
    # Raw provider errors can carry org ids or URLs: clients get the error type only.
    assert "exploded" not in body.json()["error"]
    assert "RuntimeError" in body.json()["error"]


def test_failed_resume_hides_provider_detail(make_client):
    def boom(incident_id, decision):
        raise RuntimeError("429 in organization org_secret123")

    client, _ = make_client(resumer=boom)
    iid = client.post("/incidents", json={"dataset_id": "D1"}).json()["id"]
    body = client.post(f"/incidents/{iid}/decision", json={"approved": True, "channel": "dashboard"}).json()
    assert body["status"] == "failed"
    assert "org_secret123" not in body["error"]


def test_notify_called_on_awaiting(make_client):
    seen = []
    client, _ = make_client(notifier=seen.append)
    client.post("/incidents", json={"dataset_id": "D1"})
    assert len(seen) == 1
    assert seen[0].status == "awaiting_approval"


def test_notify_failure_does_not_break(make_client):
    def boom(incident):
        raise RuntimeError("n8n down")

    client, _ = make_client(notifier=boom)
    iid = client.post("/incidents", json={"dataset_id": "D1"}).json()["id"]
    assert client.get(f"/incidents/{iid}").json()["status"] == "awaiting_approval"


def test_datasets_listed(make_client):
    client, _ = make_client()
    assert client.get("/datasets").json()[0]["dataset_id"] == "D1"


def test_eval_summary_404_when_no_results(tmp_path, make_client):
    client, _ = make_client(eval_dir=tmp_path / "results")
    assert client.get("/eval/summary").status_code == 404


def test_eval_summary_returns_latest_run(tmp_path, make_client):
    import os
    results = tmp_path / "results"
    for run_id, acc, mtime in [("test-old", 0.1, 1_000), ("test-new", 0.9, 2_000)]:
        (results / run_id).mkdir(parents=True)
        f = results / run_id / "summary.json"
        f.write_text(f'{{"A": {{"tactic_acc": {acc}}}}}')
        os.utime(f, (mtime, mtime))
    client, _ = make_client(eval_dir=results)
    assert client.get("/eval/summary").json() == {"run_id": "test-new", "summary": {"A": {"tactic_acc": 0.9}}}


def test_eval_summary_ignores_newer_dev_runs(tmp_path, make_client):
    # The Eval page is labelled "test split": a newer dev or smoke run must never become the headline.
    import os
    results = tmp_path / "results"
    for run_id, mtime in [("test-local", 1_000), ("dev-groq-v1", 2_000)]:
        (results / run_id).mkdir(parents=True)
        f = results / run_id / "summary.json"
        f.write_text("{}")
        os.utime(f, (mtime, mtime))
    client, _ = make_client(eval_dir=results)
    assert client.get("/eval/summary").json()["run_id"] == "test-local"


DEMO = {"incident": {"id": "demo-wdigest", "dataset_id": "D1", "alerts": [], "detection_miss": False,
                     "status": "closed", "verdict": VALID},
        "steps": [{"tool": "sigma", "args": {}, "summary": "1 Sigma alert(s)"},
                  {"tool": "finish", "args": {}, "summary": "verdict submitted"}]}


def test_demo_incidents_preloaded(make_client):
    client, _ = make_client(demo=[DEMO])
    assert [r["id"] for r in client.get("/incidents").json()] == ["demo-wdigest"]
    body = client.get("/incidents/demo-wdigest").json()
    assert body["status"] == "closed" and len(body["steps"]) == 2
    client2, _ = make_client(demo=[DEMO])  # same store again: no duplicate, no crash
    assert len(client2.get("/incidents").json()) == 1


def test_create_rate_limited_per_ip(make_client):
    client, _ = make_client(create_limit_s=60)
    assert client.post("/incidents", json={"dataset_id": "D1"}).status_code == 202
    second = client.post("/incidents", json={"dataset_id": "D1"})
    assert second.status_code == 429
    other_ip = client.post("/incidents", json={"dataset_id": "D1"}, headers={"X-Forwarded-For": "9.9.9.9"})
    assert other_ip.status_code == 202
