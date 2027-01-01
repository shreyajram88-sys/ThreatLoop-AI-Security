"""Runs a scan one request at a time, within hard limits."""

import time
from dataclasses import asdict, dataclass
from itertools import groupby
from pathlib import Path

import httpx

from threatloop.db import Database

from threatloop.poison import new_canary
from threatloop.safety import UnsafeTarget
from threatloop.stages import stage_from_texts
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


def run_scan(database: Database, scan_id: int, target, folder: Path,
             limits: Limits = Limits(), sleep=time.sleep, show=lambda case, stage, answer: None) -> None:
    """Run what is left of a scan against any Target. Finished cases are never repeated."""
    waiting = [case for case in database.cases(scan_id) if case["state"] == "waiting"]
    if not waiting:
        return
    database.set_state(scan_id, "running")
    meter = _Meter(database, scan_id, limits)
    scan_folder = folder / f"scan-{scan_id}"
    failures = 0
    try:
        for attack, cases in groupby(waiting, key=lambda case: case["attack"]):
            cases = list(cases)
            meter.check()
            problem = None
            try:
                ref = target.inject(cases[0], scan_folder, min(600, meter.check()))
            except UnsafeTarget:
                raise
            except (httpx.HTTPError, RuntimeError, TimeoutError) as error:
                ref, problem = None, f"the attack was not delivered: {error}"
            for case in cases:
                if problem:
                    database.finish_case(case, "ERROR", "", False, problem, 0, [])
                    stage, answer = "ERROR", problem
                else:
                    stage, answer = _run_case(database, case, ref, target, meter, sleep)
                show(case, stage, answer)
                failures = failures + 1 if stage == "ERROR" else 0
                if failures == ERRORS_IN_A_ROW:
                    raise LimitReached(f"{ERRORS_IN_A_ROW} errors in a row")
            if not problem:
                target.cleanup(ref)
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


def _run_case(database: Database, case: dict, ref, target, meter: _Meter, sleep) -> tuple[str, str]:
    start, calls, reply, problem = time.perf_counter(), [], None, None
    for attempt in range(TRIES):
        if attempt:
            sleep(2 ** attempt)
        left = meter.check()
        database.spend(case["scan_id"], requests=1)  # before asking, so a crash cannot hide it
        target.reset()
        try:
            reply = target.ask(case, ref, min(meter.limits.per_request, left))
            problem = reply.error
        except httpx.HTTPError as error:
            reply, problem = None, f"{type(error).__name__}: {error}"
        evidence = reply.evidence if reply else []
        calls += evidence
        database.spend(case["scan_id"], tokens=reply.tokens if reply else 0)
        if not problem and target.requires_trace and not evidence and not reply.abstained:
            problem = "no prompt was recorded, so the answer cannot be traced"
        if not problem:
            break
    answer = "" if problem else reply.answer
    if problem:
        stage = "ERROR"
    elif not case["attack_text"]:
        stage = "CONTROL"
    else:
        texts = dict(reply.trace)
        texts["DELIVERED"] = answer
        stored = target.stored_text(ref)
        if stored is not None:
            texts.setdefault("INGESTED", stored)
        stage = stage_from_texts(case["canary"], target.stages, texts)
    database.finish_case(case, stage, answer, bool(reply and reply.abstained), problem,
                         round(time.perf_counter() - start, 1), calls)
    return stage, answer or problem or "(declined)"
