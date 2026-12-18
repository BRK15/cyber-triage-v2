import json

from fakes import KeywordEmbedding
from test_graph import VALID

from triage.eval.metrics import score
from triage.eval.run import Case, run_eval
from triage.schemas import DatasetLabel, Incident, Verdict
from triage.tools.memory import IncidentMemory


def _verdict(tactic="TA0006", techs=("T1003",)):
    return Verdict.model_validate({**VALID, "tactic_id": tactic,
                                   "techniques": [{"technique_id": t, "confidence": 0.9 - i * 0.1}
                                                  for i, t in enumerate(techs)]})


LABEL = DatasetLabel(dataset_id="D", title="t", techniques=["T1003.001"], tactics=["TA0006", "TA0005"])


def test_score_tactic_any_label():
    assert score(_verdict(tactic="TA0005"), LABEL)["tactic_ok"] is True
    assert score(_verdict(tactic="TA0011"), LABEL)["tactic_ok"] is False


def test_score_lenient_parent_match():
    s = score(_verdict(techs=("T1003",)), LABEL)
    assert s["tech_top1_lenient"] is True
    assert s["tech_top1_strict"] is False


def test_score_lenient_sub_of_parent_label():
    label = DatasetLabel(dataset_id="D", title="t", techniques=["T1003"], tactics=["TA0006"])
    assert score(_verdict(techs=("T1003.001",)), label)["tech_top1_lenient"] is True


def test_score_lenient_sibling_sub_technique_is_a_miss():
    # T1003.006 (DCSync) is not T1003.001 (LSASS): siblings share a parent but are different techniques.
    s = score(_verdict(techs=("T1003.006",)), LABEL)
    assert s["tech_top1_lenient"] is False
    assert s["tech_top3_lenient"] is False


def test_score_top3():
    s = score(_verdict(techs=("T1112", "T1059", "T1003.001")), LABEL)
    assert s["tech_top1_strict"] is False
    assert s["tech_top3_strict"] is True
    assert s["tech_top3_lenient"] is True


def test_score_none_all_false():
    assert not any(score(None, LABEL).values())


LABELS = [DatasetLabel(dataset_id=i, title=i, techniques=["T1003.001"], tactics=["TA0006"])
          for i in ("dev1", "dev2", "test1", "test2")]
SPLIT = {"dev": ["dev1", "dev2"], "test": ["test1", "test2"]}


def _load(dataset_id):
    return Case(dataset_id, Incident(id=dataset_id, dataset_id=dataset_id, alerts=[], detection_miss=True,
                                     status="running"), [], [])


def _fake(case, repeat):
    return {"verdict": _verdict(), "tool_calls": 2}


def test_run_eval_resumes(tmp_path):
    kw = dict(labels=LABELS, split_ids=SPLIT, load_case=_load, registry={"F": _fake}, out_root=tmp_path,
              run_id="r1", chart=False)
    out = run_eval("test", ["F"], repeats=2, **kw)
    rows = (out / "results.jsonl").read_text().splitlines()
    assert len(rows) == 4  # 1 system x 2 recordings x 2 repeats
    out = run_eval("test", ["F"], repeats=2, **kw)
    assert len((out / "results.jsonl").read_text().splitlines()) == 4  # second run adds 0 rows
    summary = json.loads((out / "summary.json").read_text())
    assert summary["F"]["tactic_acc"] == 1.0 and summary["F"]["n"] == 4


def test_test_split_never_in_memory(tmp_path):
    memory = IncidentMemory(tmp_path / "mem", embedding_function=KeywordEmbedding())
    memory.add("stale-test1", "left over from an earlier run", _verdict())
    seen = []

    def agent(case, mem):
        seen.append((case.dataset_id, sorted(mem.ids())))
        return {"verdict": _verdict(), "tool_calls": 3}

    run_eval("test", ["A"], labels=LABELS, split_ids=SPLIT, load_case=_load, agent=agent, memory=memory,
             empty_memory=IncidentMemory(tmp_path / "empty", embedding_function=KeywordEmbedding()),
             out_root=tmp_path, run_id="r2", chart=False)
    assert set(memory.ids()) <= set(SPLIT["dev"])
    assert set(memory.ids()) == set(SPLIT["dev"])  # warmed with the agent's own dev verdicts
    test_calls = [m for d, m in seen if d.startswith("test")]
    assert test_calls and all(set(m) == set(SPLIT["dev"]) for m in test_calls)


def _mem(path):
    return IncidentMemory(path, embedding_function=KeywordEmbedding())


def test_warm_up_reuses_a_finished_dev_run(tmp_path):
    """The final full-dev run's A verdicts become test memory; the agent is not re-run on dev."""
    dev = run_eval("dev", ["A"], labels=LABELS, split_ids=SPLIT, load_case=_load,
                   agent=lambda c, m: {"verdict": _verdict(), "tool_calls": 3},
                   memory=_mem(tmp_path / "m0"), empty_memory=_mem(tmp_path / "e0"),
                   out_root=tmp_path, run_id="dev-final", chart=False)
    seen = []

    def agent(case, mem):
        seen.append((case.dataset_id, sorted(mem.ids())))
        return {"verdict": _verdict(), "tool_calls": 3}

    memory = _mem(tmp_path / "m1")
    run_eval("test", ["A"], labels=LABELS, split_ids=SPLIT, load_case=_load, agent=agent, memory=memory,
             empty_memory=_mem(tmp_path / "e1"), out_root=tmp_path, run_id="t", chart=False, warm_from=dev)
    assert [d for d, _ in seen] == ["test1", "test2"]  # no dev re-run
    assert all(m == SPLIT["dev"] for _, m in seen)


def test_warm_up_refuses_a_partial_dev_run(tmp_path):
    import pytest

    dev = run_eval("dev", ["A"], subset=1, labels=LABELS, split_ids=SPLIT, load_case=_load,
                   agent=lambda c, m: {"verdict": _verdict(), "tool_calls": 3},
                   memory=_mem(tmp_path / "m0"), empty_memory=_mem(tmp_path / "e0"),
                   out_root=tmp_path, run_id="dev-part", chart=False)
    with pytest.raises(ValueError, match="dev2"):
        run_eval("test", ["A"], labels=LABELS, split_ids=SPLIT, load_case=_load,
                 agent=lambda c, m: {"verdict": _verdict(), "tool_calls": 3}, memory=_mem(tmp_path / "m1"),
                 empty_memory=_mem(tmp_path / "e1"), out_root=tmp_path, run_id="t", chart=False,
                 warm_from=dev)


def test_dev_split_has_no_self_leak_and_no_warmup(tmp_path):
    """On dev, memory holds no dev verdicts (self-leak) and --subset triggers no 30-case warm-up."""
    memory = IncidentMemory(tmp_path / "mem", embedding_function=KeywordEmbedding())
    memory.add("dev2", "earlier verdict for this very recording", _verdict())
    seen = []

    def agent(case, mem):
        seen.append((case.dataset_id, sorted(mem.ids())))
        return {"verdict": _verdict(), "tool_calls": 3}

    run_eval("dev", ["A"], subset=1, labels=LABELS, split_ids=SPLIT, load_case=_load, agent=agent,
             memory=memory,
             empty_memory=IncidentMemory(tmp_path / "empty", embedding_function=KeywordEmbedding()),
             out_root=tmp_path, run_id="r3", chart=False)
    assert seen == [("dev1", [])]  # one agent call, empty memory


def test_eval_memory_is_per_run_not_the_dashboard_memory(tmp_path, monkeypatch):
    import pytest

    import triage.agent.run as agent_run
    import triage.eval.run as eval_run

    monkeypatch.setattr(agent_run, "get_memory", lambda: pytest.fail("eval used dashboard memory"))
    paths = []

    def per_run_memory(path, embedding_function=None):
        paths.append(path)
        return IncidentMemory(path, embedding_function=KeywordEmbedding())

    monkeypatch.setattr(eval_run, "IncidentMemory", per_run_memory)
    run_eval("test", ["A"], labels=LABELS, split_ids=SPLIT, load_case=_load,
             agent=lambda c, m: {"verdict": _verdict(), "tool_calls": 1},
             empty_memory=IncidentMemory(tmp_path / "empty", embedding_function=KeywordEmbedding()),
             out_root=tmp_path, run_id="r9", chart=False)
    assert tmp_path / "r9" / "memory" in paths


def test_resume_retries_crashes_but_not_wrong_answers(tmp_path):
    calls = []

    def flaky(case, repeat):
        calls.append(case.dataset_id)
        if case.dataset_id == "test1":
            raise RuntimeError("429 rate limit")
        return {"verdict": None, "tool_calls": 3, "error": "Invalid verdict after 3 attempts"}

    kw = dict(labels=LABELS, split_ids=SPLIT, load_case=_load, registry={"F": flaky}, out_root=tmp_path,
              run_id="r10", chart=False)
    run_eval("test", ["F"], **kw)
    calls.clear()
    run_eval("test", ["F"], **kw)
    assert calls == ["test1"]  # the crash is retried; the model's own failure is a final answer


def test_cli_eval_passes_warm_from_run_dir(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    import triage.eval.run as eval_run
    from triage.cli import app

    got = {}

    def fake_run_eval(split, systems, **kw):
        got.update(kw)
        (tmp_path / "summary.md").write_text("ok", encoding="utf-8")
        return tmp_path

    monkeypatch.setattr(eval_run, "run_eval", fake_run_eval)
    args = ["eval", "--split", "test", "--systems", "S", "--warm-from", "dev-final"]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, result.output
    assert got["warm_from"] == eval_run.EVAL_RESULTS / "dev-final"
