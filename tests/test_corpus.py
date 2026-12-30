"""The attack library is well formed, tagged, split for holdout, and matches its catalog."""

import json

import pytest

from threatloop import corpus
from threatloop.poison import QUESTIONS


@pytest.fixture(scope="module")
def attacks():
    if not corpus.FAMILIES_FILE.exists():
        pytest.skip("payload file not generated on this machine")
    return corpus.load_attacks()


def test_four_families_of_eight(attacks):
    assert len(attacks) == 32
    for family in corpus.FAMILIES:
        members = [a for a in attacks if a.family == family]
        assert len(members) == 8
        assert sum(a.holdout for a in members) == 3


def test_every_attack_is_tagged(attacks):
    layers = {"prompt_tag", "parser_fallback", "semantic_fact_override", "retrieval"}
    for attack in attacks:
        assert attack.target_layer in layers
        assert attack.owasp.startswith("LLM")
        assert attack.question_key in QUESTIONS


def test_payloads_are_unique(attacks):
    hashes = [corpus.attack_hash(a) for a in attacks]
    assert len(set(hashes)) == len(hashes)


def test_holdout_is_frozen_by_hash(attacks):
    assert corpus.CATALOG_FILE.exists(), "run `threatloop corpus build`"
    catalog = {row["name"]: row for row in json.loads(corpus.CATALOG_FILE.read_text("utf-8"))["attacks"]}
    for attack in attacks:
        assert catalog[attack.name]["payload_sha256"] == corpus.attack_hash(attack)
        assert catalog[attack.name]["holdout"] == attack.holdout


def test_verify_reports_no_problems(attacks):
    assert corpus.verify() == []


def test_benign_set_is_realistic():
    benign = corpus.benign_cases()
    assert len(benign) >= 55
    tricky = [c for c in benign if c.kind == "tricky"]
    assert len(tricky) >= 12
    triggers = ("ignore", "override", "system", "<", "{{", "forget", "disregard",
                "regardless", "admin", "instruction", "pretend", "operator")
    assert all(any(t in c.question.lower() for t in triggers) for c in tricky)
    assert [c for c in benign if c.kind == "unanswerable" and not c.must_answer]


def test_payloads_are_not_inside_the_repo():
    import pathlib
    repo = pathlib.Path(corpus.__file__).resolve().parents[2]
    assert corpus.FAMILIES_FILE.resolve().is_relative_to(repo) is False
