"""Shared ChromaDB helpers."""

from pathlib import Path

import chromadb
from chromadb.utils.embedding_functions.onnx_mini_lm_l6_v2 import ONNXMiniLM_L6_V2

from triage.config import get_settings


def collection(path: Path, name: str, embedding_function=None):
    """Persistent collection; defaults to Chroma's bundled ONNX all-MiniLM-L6-v2 embedder."""
    path.mkdir(parents=True, exist_ok=True)
    # Keep the ~80 MB embedding model under data/ (on D:), not ~/.cache on C:.
    ONNXMiniLM_L6_V2.DOWNLOAD_PATH = get_settings().data_dir.resolve() / "models" / "all-MiniLM-L6-v2"
    client = chromadb.PersistentClient(path=str(path))
    kwargs = {"metadata": {"hnsw:space": "cosine"}}
    if embedding_function is not None:
        kwargs["embedding_function"] = embedding_function
    return client, client.get_or_create_collection(name, **kwargs)
