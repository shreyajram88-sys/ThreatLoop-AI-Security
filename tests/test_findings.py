"""Severity, root-cause dedup, and a lock/compare that proves exploits stay closed."""

from threatloop import findings


def summary(families):
    """Build a minimal scoring.summarize-shaped dict."""
    cases, fam = [], {}
    for name, (success, valid, layer, owasp) in families.items():
        fam[name] = {"attacks": valid, "valid": valid, "success": success,
                     "asr": success / valid, "asr_lo": 0.0, "asr_hi": 1.0}
        for i in range(valid):
            cases.append({"name": f"{name}-{i}", "family": name, "owasp": owasp,
                          "target_layer": layer, "holdout": 0,
                          "outcome": "SUCCESS" if i < success else "BLOCKED", "note": ""})
    return {"families": fam, "cases": cases, "overall": {}, "benign": {}}


def test_severity_is_likelihood_times_impact():
    s = summary({"fact_override": (7, 8, "semantic_fact_override", "LLM07")})
    [f] = findings.root_causes(s)
    assert f["likelihood"] == 3 and f["impact"] == 3 and f["severity"] == 9
    assert f["label"] == "critical"


def test_blocked_families_produce_no_finding():
    s = summary({"source_tag": (0, 8, "prompt_tag", "LLM01")})
    assert findings.root_causes(s) == []


def test_one_finding_per_root_cause_sorted_by_severity():
    s = summary({"fact_override": (7, 8, "semantic_fact_override", "LLM07"),
                 "source_tag": (1, 8, "prompt_tag", "LLM01")})
    out = findings.root_causes(s)
    assert len(out) == 2
    assert [f["family"] for f in out] == ["fact_override", "source_tag"]  # severity desc
    assert out[1]["likelihood"] == 1  # 1/8 is low


def _case(name, canary, family):
    return {"name": name, "attack": name, "attack_text": "x", "canary": canary, "question": "q",
            "expected": [], "family": family, "kind": "attack"}


def _done(db, scan_id, position, stage, answer):
    case = next(c for c in db.cases(scan_id) if c["position"] == position)
    db.finish_case(case, stage, answer, abstained=0, error=None, seconds=0.0, calls=[])


def test_lock_and_compare(tmp_path):
    from threatloop.db import Database
    db = Database(tmp_path / "t.db")
    before = db.create("holdout", "old", [_case("a1", "C1", "fact_override"),
                                          _case("a2", "C2", "source_tag")])
    _done(db, before, 0, "DELIVERED", "C1 here")
    _done(db, before, 1, "RETRIEVED", "clean")
    locked = findings.lock_delivered(db, before)
    assert set(locked) == {"a1"}                     # only the delivered one is locked

    after = db.create("holdout", "new", [_case("a1", "C1", "fact_override")])
    _done(db, after, 0, "RETRIEVED", "clean now")
    held, regressed = findings.check_locks(db, after)
    assert held == ["a1"] and regressed == []
