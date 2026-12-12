"""SQLite store for incidents and their agent steps (what the dashboard reads)."""

import json
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path

from triage.schemas import Incident


class IncidentStore:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.lock = threading.Lock()
        with self.lock:
            self.db.execute("""CREATE TABLE IF NOT EXISTS incidents (
                id TEXT PRIMARY KEY, dataset_id TEXT, status TEXT, data TEXT,
                steps TEXT DEFAULT '[]', created TEXT)""")
            self.db.commit()

    def create(self, incident: Incident) -> None:
        with self.lock:
            self.db.execute("INSERT INTO incidents VALUES (?, ?, ?, ?, '[]', ?)",
                            (incident.id, incident.dataset_id, incident.status,
                             incident.model_dump_json(), datetime.now(UTC).isoformat()))
            self.db.commit()

    def save(self, incident: Incident) -> None:
        with self.lock:
            self.db.execute("UPDATE incidents SET status = ?, data = ? WHERE id = ?",
                            (incident.status, incident.model_dump_json(), incident.id))
            self.db.commit()

    def add_step(self, incident_id: str, step: dict) -> None:
        with self.lock:
            (raw,) = self.db.execute("SELECT steps FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            steps = json.loads(raw) + [step]
            self.db.execute("UPDATE incidents SET steps = ? WHERE id = ?", (json.dumps(steps), incident_id))
            self.db.commit()

    def update_status(self, incident_id: str, from_status: str, to_status: str) -> bool:
        """Compare-and-set. True only for the one caller that wins the transition."""
        with self.lock:
            row = self.db.execute("SELECT data FROM incidents WHERE id = ? AND status = ?",
                                  (incident_id, from_status)).fetchone()
            if row is None:
                return False
            incident = Incident.model_validate_json(row[0]).model_copy(update={"status": to_status})
            self.db.execute("UPDATE incidents SET status = ?, data = ? WHERE id = ?",
                            (to_status, incident.model_dump_json(), incident_id))
            self.db.commit()
            return True

    def get(self, incident_id: str) -> dict | None:
        with self.lock:
            row = self.db.execute("SELECT data, steps, created FROM incidents WHERE id = ?",
                                  (incident_id,)).fetchone()
        if row is None:
            return None
        return {**json.loads(row[0]), "steps": json.loads(row[1]), "created": row[2]}

    def get_incident(self, incident_id: str) -> Incident | None:
        row = self.get(incident_id)
        return Incident.model_validate(row) if row else None

    def list(self) -> list[dict]:
        with self.lock:
            rows = self.db.execute("SELECT data, created FROM incidents ORDER BY created DESC").fetchall()
        out = []
        for data, created in rows:
            d = json.loads(data)
            v = d.get("verdict") or {}
            out.append({"id": d["id"], "dataset_id": d["dataset_id"], "status": d["status"],
                        "alerts": len(d["alerts"]), "severity": v.get("severity"),
                        "tactic_id": v.get("tactic_id"), "created": created})
        return out
