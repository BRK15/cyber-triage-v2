"""Long-term memory of past incidents (the agent's own closed verdicts)."""

from pathlib import Path

from triage.schemas import Verdict
from triage.tools._chroma import collection


class IncidentMemory:
    def __init__(self, path: Path, embedding_function=None) -> None:
        self.path, self.ef = path, embedding_function
        self.client, self.col = collection(path, "incidents", embedding_function)

    def add(self, incident_id: str, summary: str, verdict: Verdict) -> None:
        self.col.upsert(
            ids=[incident_id],
            documents=[summary],
            metadatas=[{"tactic_id": verdict.tactic_id,
                        "techniques": ",".join(t.technique_id for t in verdict.techniques),
                        "severity": verdict.severity}],
        )

    def ids(self) -> list[str]:
        return self.col.get()["ids"]

    def search(self, query: str, k: int = 3) -> list[dict]:
        if self.col.count() == 0:
            return []
        res = self.col.query(query_texts=[query], n_results=min(k, self.col.count()))
        return [{"incident_id": i, "summary": d, **m}
                for i, d, m in zip(res["ids"][0], res["documents"][0], res["metadatas"][0], strict=True)]

    def clear(self) -> None:
        self.client.delete_collection("incidents")
        self.client, self.col = collection(self.path, "incidents", self.ef)
