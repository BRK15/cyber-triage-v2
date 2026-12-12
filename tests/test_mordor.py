from pathlib import Path

from triage.data.mordor import make_split, parse_label

FIX = Path(__file__).parent / "fixtures"


def test_label_parsing():
    label = parse_label((FIX / "SDWIN-190518201922.yaml").read_text())
    assert label.dataset_id == "SDWIN-190518201922"
    assert label.techniques == ["T1112"]
    assert label.tactics == ["TA0005"]


def test_label_parsing_subtechnique():
    text = (
        "title: X\nid: SDWIN-1\nplatform:\n- Windows\n"
        "attack_mappings:\n  - technique: T1222\n    sub-technique: \"001\"\n"
        "    tactics:\n      - TA0005\n"
    )
    assert parse_label(text).techniques == ["T1222.001"]


def test_split_is_deterministic_and_disjoint():
    ids = [f"SDWIN-{i:03d}" for i in range(100)]
    a, b = make_split(ids), make_split(list(reversed(ids)))
    assert a == b
    assert not set(a["dev"]) & set(a["test"])
    assert len(a["dev"]) == 30
    assert len(a["dev"]) + len(a["test"]) == 100
