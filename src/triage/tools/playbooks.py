"""RAG over MITRE ATT&CK technique descriptions and incident-response playbooks."""

import json
from pathlib import Path

from triage.tools._chroma import collection

SNIPPET = 700


class PlaybookIndex:
    def __init__(self, path: Path, embedding_function=None) -> None:
        self.client, self.col = collection(path, "playbooks", embedding_function)

    def add_documents(self, docs: list[tuple[str, str]], batch: int = 200) -> None:
        """docs: (id, text). IDs are ATT&CK technique IDs or playbook section names."""
        for i in range(0, len(docs), batch):
            chunk = docs[i : i + batch]
            self.col.upsert(ids=[d[0] for d in chunk], documents=[d[1] for d in chunk])

    def count(self) -> int:
        return self.col.count()

    def search(self, query: str, k: int = 4) -> str:
        res = self.col.query(query_texts=[query], n_results=min(k, max(self.col.count(), 1)))
        pairs = zip(res["ids"][0], res["documents"][0], strict=True)
        hits = [{"id": i, "text": d[:SNIPPET]} for i, d in pairs]
        return json.dumps(hits)
