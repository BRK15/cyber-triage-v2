"""First-run bootstrap for a fresh clone or container: Sigma rules + the ATT&CK/playbook index.

Idempotent: each step is skipped when its output already exists, so the Docker entrypoint can run it
on every start. Mordor recordings are not fetched here; they download on first use.
"""

import io
import runpy
import zipfile
from collections.abc import Callable
from pathlib import Path

import httpx

# SigmaHQ commit the detection coverage (eval/coverage.md) was measured with.
SIGMA_COMMIT = "97a340da810a1dc0a0f937caf462c912a9923528"
SIGMA_URL = f"https://github.com/SigmaHQ/sigma/archive/{SIGMA_COMMIT}.zip"
REPO_ROOT = Path(__file__).resolve().parents[2]


def _download(url: str) -> bytes:
    return httpx.get(url, timeout=300, follow_redirects=True).raise_for_status().content


def ensure_sigma(data_dir: Path, fetch: Callable[[str], bytes] = _download) -> Path:
    """Extract rules/windows of the pinned SigmaHQ commit into data/sigma/rules/windows."""
    dest = data_dir / "sigma" / "rules" / "windows"
    if dest.exists() and any(dest.rglob("*.yml")):
        return dest
    prefix = f"sigma-{SIGMA_COMMIT}/rules/windows/"
    with zipfile.ZipFile(io.BytesIO(fetch(SIGMA_URL))) as z:
        for name in z.namelist():
            if name.startswith(prefix) and not name.endswith("/"):
                target = dest / name[len(prefix):]
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(z.read(name))
    return dest


def ensure_index(data_dir: Path) -> None:
    """Build the ATT&CK + playbook index and attack_techniques.json if either is missing."""
    if (data_dir / "attack_techniques.json").exists() and (data_dir / "chroma").exists():
        return
    runpy.run_path(str(REPO_ROOT / "scripts" / "build_index.py"), run_name="__main__")


def setup(data_dir: Path, log: Callable[[str], None] = print) -> None:
    data_dir.mkdir(parents=True, exist_ok=True)
    log(f"sigma rules: {ensure_sigma(data_dir)}")
    ensure_index(data_dir)
    log("attack index: ready")
