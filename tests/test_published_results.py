"""CI commit-tie gate: the published results snapshot must belong to a hardened Verity, not the pre-fix one.

If someone re-exports the baseline scan (Verity a58c3f3) over report/latest.json and tries to pass it off as
a hardened result, the first test fails. The second re-checks the committed snapshot is payload-free.
"""

import json
from pathlib import Path

import pytest

from threatloop import report

ROOT = Path(__file__).resolve().parent.parent
PUBLISHED = ROOT / "report" / "latest.json"
MANIFEST = Path(__file__).parent / "pinned" / "PINNED.json"


def _published():
    if not PUBLISHED.exists():
        pytest.fail(f"missing published export: {PUBLISHED} (run `threatloop export <scan> --out report`)")
    return json.loads(PUBLISHED.read_text(encoding="utf-8"))


def test_published_results_tied_to_a_fixed_commit():
    man = json.loads(MANIFEST.read_text(encoding="utf-8"))
    commit = _published()["scan"]["verity_commit"]
    assert commit != man["rejected_pre_fix_commit"], "published results are from the PRE-FIX Verity"
    accepted = man["accepted_fix_commits"]
    assert any(commit.startswith(c) or c.startswith(commit) for c in accepted), \
        f"published Verity commit {commit!r} is not a recognised fixed commit"


def test_published_results_are_scrubbed():
    report.assert_scrubbed(_published())
