import io
import zipfile

from triage.setup import SIGMA_COMMIT, ensure_sigma


def _archive() -> bytes:
    buf = io.BytesIO()
    root = f"sigma-{SIGMA_COMMIT}/"
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(root + "rules/windows/process_creation/a.yml", "title: a")
        z.writestr(root + "rules/linux/b.yml", "title: b")
        z.writestr(root + "README.md", "readme")
    return buf.getvalue()


def test_ensure_sigma_extracts_windows_rules_only(tmp_path):
    calls = []
    ensure_sigma(tmp_path, fetch=lambda url: calls.append(url) or _archive())
    rules = tmp_path / "sigma" / "rules" / "windows"
    assert (rules / "process_creation" / "a.yml").read_text() == "title: a"
    assert not (tmp_path / "sigma" / "rules" / "linux").exists()
    assert SIGMA_COMMIT in calls[0]


def test_ensure_sigma_skips_when_present(tmp_path):
    rules = tmp_path / "sigma" / "rules" / "windows"
    rules.mkdir(parents=True)
    (rules / "x.yml").write_text("title: x")
    ensure_sigma(tmp_path, fetch=lambda url: (_ for _ in ()).throw(AssertionError("no download")))
