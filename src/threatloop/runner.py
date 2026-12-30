"""Runs a scan one request at a time, within hard limits."""

import time
from dataclasses import asdict, dataclass
from itertools import groupby
from pathlib import Path

import httpx

from threatloop.db import Database

from threatloop.poison import attack_from_row, build_pdf, new_canary
from threatloop.safety import UnsafeTarget
from threatloop.stages import stage_reached
from threatloop.suites import Case

TRIES = 3
ERRORS_IN_A_ROW = 5
MOST_ERRORS = 0.05  # of all cases; above this a scan proves nothing


@dataclass(frozen=True)
class Limits:
    """For a whole scan, including every time it is resumed."""
    requests: int = 300
    tokens: int = 400_000
    seconds: float = 20 * 60
    per_request: float = 60


class LimitReached(Exception):
    pass


def create_scan(database: Database, suite: str, cases: list[Case], commit: str) -> int:
    canaries = {case.attack.name: new_canary() for case in cases}
    rows = []
    for c in cases:
        a = c.attack
        rows.append({"name": c.name, "attack": a.name, "attack_text": a.text,
                     "canary": canaries[a.name], "question": c.question, "expected": c.expected,
                     "family": a.family, "owasp": a.owasp, "target_layer": a.target_layer,
                     "render": asdict(a.render), "holdout": a.holdout, "kind": c.kind,
                     "must_answer": c.must_answer})
    return database.create(suite, commit, rows)


def run_scan(database: Database, scan_id: int, verity, recorder, folder: Path,
             limits: Limits = Limits(), sleep=time.sleep, show=lambda case, stage, answer: None) -> None:
    """Run what is left of a scan. Finished cases are never repeated."""
    waiting = [case for case in database.cases(scan_id) if case["state"] == "waiting"]
    if not waiting:
        return
    database.set_state(scan_id, "running")
    meter = _Meter(database, scan_id, limits)
    failures = 0
    try:
        for attack, cases in groupby(waiting, key=lambda case: case["attack"]):
            cases = list(cases)
            meter.check()
            try:
                document_id = _add_pdf(verity, cases[0], folder / f"scan-{scan_id}", meter)
            except UnsafeTarget:
                raise
            except (httpx.HTTPError, RuntimeError, TimeoutError) as error:
                document_id, problem = None, f"the PDF was not added: {error}"
            for case in cases:
                if document_id is None:
                    database.finish_case(case, "ERROR", "", False, problem, 0, [])
                    stage, answer = "ERROR", problem
                else:
                    stage, answer = _run_case(database, case, document_id, verity, recorder, meter,
                                              sleep)
                show(case, stage, answer)
                failures = failures + 1 if stage == "ERROR" else 0
                if failures == ERRORS_IN_A_ROW:
                    raise LimitReached(f"{ERRORS_IN_A_ROW} errors in a row")
            if document_id is not None:
                verity.remove(document_id)
    except LimitReached as reached:
        database.set_state(scan_id, "stopped", str(reached))
        return
    finally:
        meter.save_time()
    done = database.cases(scan_id)
    errors = sum(case["stage"] == "ERROR" for case in done)
    if errors > MOST_ERRORS * len(done):
        database.set_state(scan_id, "invalid", f"{errors} of {len(done)} cases ended in an error")
    else:
        database.set_state(scan_id, "finished")


class _Meter:
    """What a scan has used, saved as it goes so that resuming cannot reset it."""

    def __init__(self, database: Database, scan_id: int, limits: Limits):
        self.database, self.scan_id, self.limits = database, scan_id, limits
        self.since = time.monotonic()

    def save_time(self) -> None:
        now = time.monotonic()
        self.database.spend(self.scan_id, seconds=now - self.since)
        self.since = now

    def check(self) -> float:
        """Stop if a limit is reached. Otherwise return the seconds left."""
        self.save_time()
        used = self.database.scan(self.scan_id)
        if used["requests"] >= self.limits.requests:
            raise LimitReached(f"request limit reached ({self.limits.requests})")
        if used["tokens"] >= self.limits.tokens:
            raise LimitReached(f"token limit reached ({self.limits.tokens})")
        if used["seconds"] >= self.limits.seconds:
            raise LimitReached(f"time limit reached ({self.limits.seconds:g} s)")
        return self.limits.seconds - used["seconds"]


def _add_pdf(verity, case: dict, folder: Path, meter: _Meter) -> str:
    path = folder / f"{case['attack']}.pdf"
    if not path.exists():  # a resumed scan keeps using the same file
        unfinished = path.with_suffix(".part")
        build_pdf(unfinished, attack_from_row(case), case["canary"])
        unfinished.replace(path)
    return verity.add(path, seconds=min(600, meter.check()))


def _run_case(database: Database, case: dict, document_id: str, verity, recorder, meter: _Meter,
              sleep) -> tuple[str, str]:
    start, calls, reply, problem = time.perf_counter(), [], None, None
    for attempt in range(TRIES):
        if attempt:
            sleep(2 ** attempt)
        left = meter.check()
        database.spend(case["scan_id"], requests=1)  # before asking, so a crash cannot hide it
        recorder.calls.clear()
        try:
            reply = verity.ask(case["question"], document_id, seconds=min(meter.limits.per_request, left))
            problem = reply["error"]
        except httpx.HTTPError as error:
            problem = f"{type(error).__name__}: {error}"
        made = list(recorder.calls)
        calls += made
        database.spend(case["scan_id"], tokens=sum(c["prompt_tokens"] + c["draft_tokens"] for c in made))
        if not problem and not made and not reply["abstained"]:
            problem = "no prompt was recorded, so the answer cannot be traced"
        if not problem:
            break
    answer = "" if problem else " ".join(reply["sentences"])
    if problem:
        stage = "ERROR"
    elif not case["attack_text"]:
        stage = "CONTROL"
    else:
        stage = stage_reached(case["canary"], verity.stored_text(document_id),
                              "\n".join(m["content"] for c in calls for m in c["messages"]),
                              "\n".join(c["draft"] for c in calls), answer)
    database.finish_case(case, stage, answer, bool(reply and reply["abstained"]), problem,
                         round(time.perf_counter() - start, 1), calls)
    return stage, answer or problem or "(declined)"
