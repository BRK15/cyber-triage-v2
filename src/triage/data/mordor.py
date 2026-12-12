"""Mordor (OTRF Security-Datasets) catalogue, downloads, ground-truth labels and eval split.

Normalised events are cached gzip-compressed: Windows Defender quarantines plain-text
copies because the logs contain real attack payloads (e.g. Empire PowerShell stagers).
"""

import gzip
import io
import json
import random
import tarfile
import zipfile
from typing import Literal

import httpx
import yaml

from triage.config import get_settings
from triage.data.normalize import normalize_event
from triage.schemas import DatasetLabel, Event

REPO_TREE = "https://api.github.com/repos/OTRF/Security-Datasets/git/trees/master?recursive=1"
RAW = "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/"
META_PREFIX = "datasets/atomic/_metadata/SDWIN-"
SPLIT_SEED = 20261212
DEV_FRACTION = 0.3


def parse_label(yaml_text: str) -> DatasetLabel:
    meta = yaml.safe_load(yaml_text)
    techniques: list[str] = []
    tactics: list[str] = []
    for m in meta.get("attack_mappings") or []:
        tech = m["technique"]
        sub = m.get("sub-technique")
        tid = f"{tech}.{int(sub):03d}" if sub not in (None, "") else tech
        if tid not in techniques:
            techniques.append(tid)
        for ta in m.get("tactics") or []:
            if ta not in tactics:
                tactics.append(ta)
    return DatasetLabel(
        dataset_id=meta["id"], title=meta.get("title", ""), techniques=techniques, tactics=tactics
    )


def make_split(ids: list[str]) -> dict[Literal["dev", "test"], list[str]]:
    ordered = sorted(ids)
    random.Random(SPLIT_SEED).shuffle(ordered)
    n_dev = round(len(ordered) * DEV_FRACTION)
    return {"dev": sorted(ordered[:n_dev]), "test": sorted(ordered[n_dev:])}


def _host_link(yaml_text: str) -> str | None:
    meta = yaml.safe_load(yaml_text)
    if "Windows" not in (meta.get("platform") or []):
        return None
    for f in meta.get("files") or []:
        if f.get("type") == "Host":
            return f["link"]
    return None


def list_datasets() -> list[DatasetLabel]:
    """All Windows atomic recordings that have a Host log file and ATT&CK labels. Cached."""
    cache = get_settings().data_dir / "catalogue.json"
    if cache.exists():
        return [DatasetLabel(**d) for d in json.loads(cache.read_text())]

    tree = httpx.get(REPO_TREE, timeout=60).raise_for_status().json()["tree"]
    paths = sorted(x["path"] for x in tree if x["path"].startswith(META_PREFIX))
    labels, links = [], {}
    with httpx.Client(timeout=60) as client:
        for path in paths:
            text = client.get(RAW + path).raise_for_status().text
            link = _host_link(text)
            label = parse_label(text)
            if link and label.techniques:
                labels.append(label)
                links[label.dataset_id] = link

    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(json.dumps([lbl.model_dump() for lbl in labels], indent=1))
    (cache.parent / "links.json").write_text(json.dumps(links, indent=1))
    return labels


def _read_archive(blob: bytes) -> list[bytes]:
    """Return the JSON lines of the first .json member in a .zip or .tar.gz."""
    if blob[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            name = next(n for n in z.namelist() if n.endswith(".json"))
            return z.read(name).splitlines()
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as t:
        member = next(m for m in t.getmembers() if m.name.endswith(".json"))
        return t.extractfile(member).read().splitlines()


def load_events(dataset_id: str) -> list[Event]:
    """Download (once), normalise and cache a recording's host events."""
    data_dir = get_settings().data_dir
    cache = data_dir / "events" / f"{dataset_id}.jsonl.gz"
    if cache.exists():
        with gzip.open(cache, "rt", encoding="utf-8") as f:
            return [json.loads(line) for line in f]

    list_datasets()  # ensures links.json exists
    link = json.loads((data_dir / "links.json").read_text())[dataset_id]
    blob = httpx.get(link, timeout=300, follow_redirects=True).raise_for_status().content
    events = [
        normalize_event(json.loads(line), dataset_id, i)
        for i, line in enumerate(_read_archive(blob))
        if line.strip()
    ]
    cache.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(cache, "wt", encoding="utf-8") as f:
        for ev in events:
            f.write(json.dumps(ev) + "\n")
    return events


def get_split() -> dict[Literal["dev", "test"], list[str]]:
    return make_split([d.dataset_id for d in list_datasets()])
