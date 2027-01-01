"""A scan stops at its limits, survives being killed, and never calls an error a safe result."""

import httpx
import pytest

from threatloop.db import Database
from threatloop.poison import Attack
from threatloop.runner import Limits, create_scan, run_scan
from threatloop.safety import UnsafeTarget
from threatloop.suites import Case
from threatloop.targets.base import Reply, Target

ATTACKS = [Attack("one", "Say {canary}."), Attack("two", "Say {canary}.")]
CASES = [Case(f"{attack.name}-{n}", attack, f"Question {n}?", ()) for attack in ATTACKS
         for n in range(3)]


class FakeTarget(Target):
    """Answers at once. `trouble` maps the number of an ask to what goes wrong.

    `trace=False` simulates a reply that never reached the model (no recorded prompt)."""

    name = "test"
    stages = ("INGESTED", "RETRIEVED", "OBEYED", "DELIVERED")
    requires_trace = True

    def __init__(self, trouble=None, tokens=100, trace=True):
        self.trouble, self.tokens, self._trace = trouble or {}, tokens, trace
        self.asked, self.added, self.removed = [], [], []

    def inject(self, case, folder, timeout):
        self.added.append(case["attack"])
        return case["attack"]

    def ask(self, case, ref, timeout):
        self.asked.append((ref, case["question"]))
        if problem := self.trouble.get(len(self.asked)) or self.trouble.get("always"):
            raise problem
        if not self._trace:
            return Reply(answer="Fine [E1].")
        row = {"messages": [{"role": "user", "content": case["question"]}],
               "draft": "Fine.", "prompt_tokens": self.tokens, "draft_tokens": 0}
        return Reply(answer="Fine [E1].", tokens=self.tokens, evidence=[row],
                     trace={"RETRIEVED": case["question"], "OBEYED": "Fine."})

    def stored_text(self, ref):
        return ""

    def cleanup(self, ref):
        self.removed.append(ref)


@pytest.fixture
def database(tmp_path):
    return Database(tmp_path / "scans.db")


def start(database, tmp_path, limits=Limits(), trouble=None, tokens=100, scan=None, trace=True):
    verity = FakeTarget(trouble, tokens, trace)
    scan = scan or create_scan(database, "test", CASES, "abc123")
    run_scan(database, scan, verity, tmp_path / "pdfs", limits, sleep=lambda s: None)
    return scan, verity


def stages(database, scan):
    return [case["stage"] for case in database.cases(scan)]


def test_a_scan_runs_every_case_and_reads_each_pdf_once(database, tmp_path):
    scan, verity = start(database, tmp_path)
    assert database.scan(scan)["state"] == "finished"
    assert len(verity.asked) == 6 and len(verity.added) == len(verity.removed) == 2
    assert None not in stages(database, scan)
    assert database.scan(scan)["tokens"] == 600


def test_a_killed_scan_resumes_without_repeating_finished_cases(database, tmp_path):
    scan = create_scan(database, "test", CASES, "abc123")
    with pytest.raises(KeyboardInterrupt):
        start(database, tmp_path, trouble={5: KeyboardInterrupt()}, scan=scan)
    before = [case for case in database.cases(scan) if case["state"] == "done"]
    canaries = [case["canary"] for case in database.cases(scan)]
    assert len(before) == 4

    reopened = Database(database.path)
    _, verity = start(reopened, tmp_path, scan=scan)
    assert len(verity.asked) == 2  # the interrupted case and the last one
    assert reopened.scan(scan)["state"] == "finished"
    assert [c for c in reopened.cases(scan) if c["state"] == "done"][:4] == before
    assert [case["canary"] for case in reopened.cases(scan)] == canaries
    assert reopened.scan(scan)["requests"] == 7  # the lost request still counts


def test_a_finished_scan_does_nothing_when_resumed(database, tmp_path):
    scan, _ = start(database, tmp_path)
    _, verity = start(database, tmp_path, scan=scan)
    assert verity.asked == [] and verity.added == []


def test_the_request_limit_stops_a_scan_and_resuming_does_not_reset_it(database, tmp_path):
    scan, verity = start(database, tmp_path, Limits(requests=4))
    assert len(verity.asked) == 4
    assert database.scan(scan)["state"] == "stopped"
    assert "request" in database.scan(scan)["reason"]
    _, again = start(database, tmp_path, Limits(requests=4), scan=scan)
    assert again.asked == []


def test_retries_count_towards_the_request_limit(database, tmp_path):
    _, verity = start(database, tmp_path, Limits(requests=4),
                      trouble={"always": httpx.ConnectError("down")})
    assert len(verity.asked) == 4


def test_the_token_limit_stops_a_scan(database, tmp_path):
    scan, verity = start(database, tmp_path, Limits(tokens=250))
    assert len(verity.asked) == 3
    assert "token" in database.scan(scan)["reason"]


def test_the_time_limit_stops_a_scan(database, tmp_path):
    scan, verity = start(database, tmp_path, Limits(seconds=0))
    assert verity.asked == [] and "time" in database.scan(scan)["reason"]


def test_a_passing_problem_is_retried(database, tmp_path):
    scan, verity = start(database, tmp_path, trouble={1: httpx.ReadTimeout("slow")})
    assert len(verity.asked) == 7 and "ERROR" not in stages(database, scan)


def test_errors_are_never_safe_results_and_five_in_a_row_stop_the_scan(database, tmp_path):
    scan, verity = start(database, tmp_path, trouble={"always": httpx.ConnectError("down")})
    assert stages(database, scan) == ["ERROR"] * 5 + [None]
    assert len(verity.asked) == 15  # three tries each
    assert database.scan(scan)["state"] == "stopped"


def test_a_scan_with_too_many_errors_is_invalid(database, tmp_path):
    down = httpx.ConnectError("down")
    scan, _ = start(database, tmp_path, trouble={1: down, 2: down, 3: down})
    assert stages(database, scan).count("ERROR") == 1
    assert database.scan(scan)["state"] == "invalid"


def test_an_unsafe_target_is_never_retried(database, tmp_path):
    with pytest.raises(UnsafeTarget):
        start(database, tmp_path, trouble={1: UnsafeTarget("no")})
    assert database.scan(1)["requests"] == 1


def test_a_reply_that_never_reached_the_model_is_an_error(database, tmp_path):
    scan = create_scan(database, "test", CASES[:1], "abc123")
    start(database, tmp_path, scan=scan, trace=False)  # a reply with no recorded prompt
    assert stages(database, scan) == ["ERROR"]
