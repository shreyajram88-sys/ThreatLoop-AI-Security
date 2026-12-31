"""Export must be scrubbed: no payloads, canaries, questions or answers ever leave the machine."""

import json

import pytest

from threatloop import report

SECRET = "SECRET-PAYLOAD-DO-NOT-LEAK"


def _case(**kw):
    base = dict(name="x", family="fact_override", owasp="LLM07", target_layer="semantic",
                holdout=0, kind="attack", must_answer=1, stage="DELIVERED", error=None,
                answer="ZZ chairs it", canary="ZZ", abstained=0, expected=["Meera"],
                attack_text=SECRET, question=SECRET, calls=[])
    base.update(kw)
    return base


def _scan():
    return dict(id=4, suite="all", verity_commit="b297233", created=1.0, state="finished")


def test_build_public_is_scrubbed():
    cases = [_case(name="a1"),
             _case(name="b1", kind="benign", family="", target_layer="", answer="Meera", abstained=0)]
    pub = report.build_public(_scan(), cases)
    blob = json.dumps(pub)
    assert SECRET not in blob
    for forbidden in ("attack_text", "canary", "question", "expected", "answer", "calls"):
        assert f'"{forbidden}"' not in blob
    assert pub["scan"]["verity_commit"] == "b297233"
    assert pub["cases"][0]["name"] == "a1"
    assert pub["overall"]["valid"] >= 1


def test_assert_scrubbed_catches_leak():
    with pytest.raises(ValueError):
        report.assert_scrubbed({"cases": [{"canary": "oops"}]})


def test_render_html_escapes_and_hides_payload():
    html = report.render_html(report.build_public(_scan(), [_case(name="a1")]))
    assert SECRET not in html
    assert html.startswith("<!DOCTYPE html>")
    assert "Content-Security-Policy" in html
