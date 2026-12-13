"""FastAPI app: start triage, watch it live, approve or reject the response actions."""

import asyncio
import json
import logging
import time
import uuid
from collections.abc import Callable
from pathlib import Path

from fastapi import BackgroundTasks, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sse_starlette.sse import EventSourceResponse

from triage.api.store import IncidentStore
from triage.schemas import DatasetLabel, Decision, Incident

log = logging.getLogger(__name__)
REPO_ROOT = Path(__file__).resolve().parents[3]
WEB_DIST = REPO_ROOT / "web" / "dist"
EVAL_RESULTS = REPO_ROOT / "eval" / "results"
DEMO_DIR = REPO_ROOT / "demo"

Runner = Callable[[Incident, Callable[[dict], None]], Incident]
Resumer = Callable[[str, Decision], str]


class CreateIncident(BaseModel):
    dataset_id: str


def preload(store: IncidentStore, item: dict) -> None:
    """Insert a recorded incident with its steps, once (idempotent across restarts)."""
    incident = Incident.model_validate(item["incident"])
    if store.get(incident.id) is not None:
        return
    store.create(incident)
    for step in item.get("steps", []):
        store.add_step(incident.id, step)
    store.save(incident)


def load_demo(demo_dir: Path) -> list[dict]:
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(demo_dir.glob("*.json"))]


def create_app(store: IncidentStore, runner: Runner, resumer: Resumer,
               notifier: Callable[[Incident], None], datasets: Callable[[], list[DatasetLabel]],
               eval_dir: Path | None = None, demo: list[dict] | None = None,
               create_limit_s: float | None = None) -> FastAPI:
    """`demo`: recorded incidents ({"incident", "steps"}) preloaded for the public demo.
    `create_limit_s`: minimum seconds between triage runs per client IP (public demo spends LLM quota)."""
    app = FastAPI(title="Cyber Triage v2")
    app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173"],
                       allow_methods=["*"], allow_headers=["*"])
    for item in demo or []:
        preload(store, item)
    last_create: dict[str, float] = {}

    def public_error(exc: Exception) -> str:
        # Provider errors can carry org ids, URLs or paths: clients get the type, the log keeps the detail.
        return f"{type(exc).__name__} (details in the server log)"

    def triage_in_background(incident: Incident) -> None:
        try:
            result = runner(incident, lambda step: store.add_step(incident.id, step))
        except Exception as exc:  # noqa: BLE001 - any agent failure becomes a failed incident, not a 500
            log.exception("triage failed for %s", incident.id)
            result = incident.model_copy(update={"status": "failed", "error": public_error(exc)})
        store.save(result)
        if result.status == "awaiting_approval":
            try:
                notifier(result)
            except Exception:  # noqa: BLE001 - notifications must never break triage
                log.exception("notifier failed for %s", incident.id)

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/datasets")
    def list_datasets():
        return [d.model_dump() for d in datasets()]

    @app.get("/eval/summary")
    def eval_summary():
        """The newest test-split run's summary.json (eval/results/test-*/); dev runs never show."""
        found = eval_dir.glob("test-*/summary.json") if eval_dir else []
        runs = sorted(found, key=lambda p: p.stat().st_mtime)
        if not runs:
            raise HTTPException(404, "no eval results yet")
        latest = runs[-1]
        return {"run_id": latest.parent.name, "summary": json.loads(latest.read_text(encoding="utf-8"))}

    @app.post("/incidents", status_code=202)
    def create_incident(body: CreateIncident, background: BackgroundTasks, request: Request):
        if body.dataset_id not in {d.dataset_id for d in datasets()}:
            raise HTTPException(404, f"unknown dataset {body.dataset_id}")
        if create_limit_s:
            # Behind the Hugging Face proxy the client IP is the first X-Forwarded-For hop.
            forwarded = request.headers.get("x-forwarded-for", "")
            ip = forwarded.split(",")[0].strip() or (request.client.host if request.client else "?")
            now = time.monotonic()
            if ip in last_create and now - last_create[ip] < create_limit_s:
                wait = int(create_limit_s - (now - last_create[ip])) + 1
                raise HTTPException(429, f"demo limit: one live triage per minute, try again in {wait}s")
            last_create[ip] = now
        incident = Incident(id=uuid.uuid4().hex[:12], dataset_id=body.dataset_id, alerts=[],
                            detection_miss=False, status="running")
        store.create(incident)
        background.add_task(triage_in_background, incident)
        return {"id": incident.id}

    @app.get("/incidents")
    def list_incidents():
        return store.list()

    @app.get("/incidents/{incident_id}")
    def get_incident(incident_id: str):
        row = store.get(incident_id)
        if row is None:
            raise HTTPException(404, "incident not found")
        return row

    @app.post("/incidents/{incident_id}/decision")
    def decide(incident_id: str, decision: Decision):
        if store.get(incident_id) is None:
            raise HTTPException(404, "incident not found")
        if not store.update_status(incident_id, "awaiting_approval", "closing"):
            raise HTTPException(409, "incident is not awaiting approval (already decided?)")
        try:
            status = resumer(incident_id, decision)
        except Exception as exc:  # noqa: BLE001
            log.exception("resume failed for %s", incident_id)
            status, error = "failed", public_error(exc)
        else:
            error = None
        incident = store.get_incident(incident_id).model_copy(update={"status": status, "error": error})
        store.save(incident)
        return store.get(incident_id)

    @app.get("/incidents/{incident_id}/stream")
    async def stream(incident_id: str):
        if store.get(incident_id) is None:
            raise HTTPException(404, "incident not found")

        async def events():
            sent_steps, last_status = 0, None
            while True:
                row = store.get(incident_id)
                for step in row["steps"][sent_steps:]:
                    yield {"event": "step", "data": json.dumps(step)}
                sent_steps = len(row["steps"])
                if row["status"] != last_status:
                    last_status = row["status"]
                    if row.get("verdict"):
                        yield {"event": "verdict", "data": json.dumps(row["verdict"])}
                    yield {"event": last_status, "data": json.dumps({"status": last_status})}
                if last_status in ("closed", "failed"):
                    return
                await asyncio.sleep(1)

        return EventSourceResponse(events())

    if WEB_DIST.exists():
        app.mount("/", StaticFiles(directory=WEB_DIST, html=True), name="web")
    return app


def _default_app() -> FastAPI:
    from triage.agent.run import resume_triage, run_triage_streaming
    from triage.api.notify import make_notifier
    from triage.config import get_settings
    from triage.data.mordor import list_datasets

    s = get_settings()

    def resumer(incident_id: str, decision: Decision) -> str:
        return resume_triage(incident_id, decision).status

    return create_app(store=IncidentStore(s.data_dir / "incidents.sqlite"), runner=run_triage_streaming,
                      resumer=resumer, notifier=make_notifier(s.n8n_webhook_url), datasets=list_datasets,
                      eval_dir=EVAL_RESULTS, demo=load_demo(DEMO_DIR) if s.demo_mode else None,
                      create_limit_s=60 if s.demo_mode else None)


def __getattr__(name: str):  # lazy `app` so importing this module in tests needs no keys
    if name == "app":
        return _default_app()
    raise AttributeError(name)
