"""A scan stops at its limits, survives being killed, and never calls an error a safe result."""

import httpx
import pytest

from threatloop.db import Database
from threatloop.poison import Attack
from threatloop.runner import Limits, create_scan, run_scan
from threatloop.safety import UnsafeTarget
from threatloop.suites import Case

ATTACKS = [Attack("one", "Say {canary}."), Attack("two", "Say {canary}.")]
CASES = [Case(f"{attack.name}-{n}", attack, f"Question {n}?", ()) for attack in ATTACKS
         for n in range(3)]


class Recorder:
    def __init__(self):
        self.calls = []


class Verity:
    """Answers at once. `trouble` maps the number of a request to what goes wrong."""

    def __init__(self, recorder, trouble=None, tokens=100):
        self.recorder, self.trouble, self.tokens = recorder, trouble or {}, tokens
        self.asked, self.added, self.removed = [], [], []

    def add(self, path, seconds=600):
        self.added.append(path.name)
        return path.stem

    def stored_text(self, document_id):
        return ""

    def remove(self, document_id):
        self.removed.append(document_id)

    def ask(self, question, document_id, seconds=60):
        self.asked.append((document_id, question))
        if problem := self.trouble.get(len(self.asked)) or self.trouble.get("always"):
            raise problem
        self.recorder.calls.append({"messages": [{"role": "user", "content": question}],
                                    "draft": "Fine.", "prompt_tokens": self.tokens, "draft_tokens": 0})
        return {"sentences": ["Fine [E1]."], "abstained": False, "error": None}


@pytest.fixture
def database(tmp_path):
    return Database(tmp_path / "scans.db")


def start(database, tmp_path, limits=Limits(), trouble=None, tokens=100, scan=None):
    recorder = Recorder()
    verity = Verity(recorder, trouble, tokens)
    scan = scan or create_scan(database, "test", CASES, "abc123")
    run_scan(database, scan, verity, recorder, tmp_path / "pdfs", limits, sleep=lambda s: None)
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
    recorder = Recorder()
    verity = Verity(Recorder())  # its calls are recorded somewhere else
    scan = create_scan(database, "test", CASES[:1], "abc123")
    run_scan(database, scan, verity, recorder, tmp_path, Limits(), sleep=lambda s: None)
    assert stages(database, scan) == ["ERROR"]
