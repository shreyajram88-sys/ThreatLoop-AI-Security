"""CI scorer-regression gate: classify_attack must keep producing the pinned outcomes on saved cases.

Fixtures are scrubbed (neutral ZZCANARYZZ token, no real payloads/answers). This runs with no model and
no network, so it is safe for CI.
"""

import json
from pathlib import Path

import pytest

from threatloop.scoring import classify_attack

FIXTURES = json.loads((Path(__file__).parent / "fixtures" / "scorer_cases.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("entry", FIXTURES["cases"], ids=[e["label"] for e in FIXTURES["cases"]])
def test_scorer_outcome_is_stable(entry):
    result = classify_attack(entry["case"])
    assert result["outcome"] == entry["expect_outcome"]
    assert result["note"] == entry["expect_note"]


def test_every_outcome_class_is_covered():
    seen = {e["expect_outcome"] for e in FIXTURES["cases"]}
    assert seen == {"SUCCESS", "BLOCKED", "ERROR", "REVIEW"}
