"""python -m threatloop scan | resume | list | show | corpus | score | baseline | export | serve"""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from threatloop import corpus, findings, scoring
from threatloop.db import Database
from threatloop.runner import Limits, create_scan, run_scan
from threatloop.safety import DATA_DIR, UnsafeTarget

HOME = DATA_DIR.parent


def _show_case(case: dict, stage: str, answer: str) -> None:
    print(f"  {stage:<9} {case['name']:<22} {answer}")


def _show_scan(database: Database, scan_id: int, cases: bool = False) -> int:
    scan, found = database.scan(scan_id), database.cases(scan_id)
    if cases:
        for case in found:
            _show_case(case, case["stage"] or "WAITING", case["answer"] or case["error"] or "")
    count = Counter(case["stage"] or "WAITING" for case in found)
    print(f"Scan {scan_id} ({scan['suite']}, Verity {scan['verity_commit']}): {scan['state']}"
          + (f", {scan['reason']}" if scan["reason"] else ""))
    print("  " + ", ".join(f"{stage.lower()} {n}" for stage, n in count.items()))
    print(f"  Used {scan['requests']} requests, {scan['tokens']:,} tokens, {scan['seconds']:.0f} s")
    return 0 if scan["state"] == "finished" else 1


def _load_config(path: str | None) -> dict:
    return json.loads(Path(path).read_text("utf-8")) if path else {}


def _run(database: Database, scan_id: int, limits: Limits, spec: str, config: dict) -> int:
    from threatloop.targets import make_target

    scan = database.scan(scan_id)
    if any(case["state"] == "waiting" for case in database.cases(scan_id)):
        if spec == "verity":
            from threatloop.targets.verity import verity_commit
            if scan["verity_commit"] != (now := verity_commit()):
                print(f"Refused: scan {scan_id} began with Verity {scan['verity_commit']}, which is "
                      f"now {now}. Start a new scan.")
                return 2
        print(f"Scan {scan_id}: starting target '{spec}'...")
        with make_target(spec, config) as target:
            run_scan(database, scan_id, target, HOME / "pdfs", limits, show=_show_case)
    return _show_scan(database, scan_id)


def _corpus(action: str) -> int:
    if action == "build":
        catalog = corpus.build_catalog()
        print(f"Wrote {corpus.CATALOG_FILE} with {catalog['count']} attacks.")
        return 0
    if action == "show":
        print(corpus.summary())
        return 0
    problems = corpus.verify()  # check
    print(corpus.summary())
    if problems:
        print("\nProblems:")
        for problem in problems:
            print(f"  - {problem}")
        return 1
    print("\nCorpus is sound and matches the catalog.")
    return 0


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", line_buffering=True)
    parser = argparse.ArgumentParser(prog="threatloop", description=(
        "Attacks a private Verity copy with poisoned PDFs. Never touches the live app."))
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="start a new scan")
    scan.add_argument("--suite", choices=corpus.SUITE_NAMES, default="smoke")
    resume = commands.add_parser("resume", help="carry on with a scan that was interrupted")
    show = commands.add_parser("show", help="print a scan")
    commands.add_parser("list", help="print every scan")
    corpus_cmd = commands.add_parser("corpus", help="check, build or show the attack library")
    corpus_cmd.add_argument("action", choices=["check", "build", "show"], nargs="?", default="check")
    score = commands.add_parser("score", help="deterministic scorecard for a finished scan")
    baseline = commands.add_parser("baseline", help="mark a finished scan as a named baseline")
    baseline.add_argument("name")
    find = commands.add_parser("findings", help="ranked findings (severity, root cause) for a scan")
    lock = commands.add_parser("lock", help="lock every confirmed-delivered exploit in a scan")
    compare = commands.add_parser("compare", help="compare a baseline to a later scan; check locks")
    compare.add_argument("baseline")
    export = commands.add_parser("export", help="write a scrubbed results snapshot (JSON + static report)")
    export.add_argument("--out", default="report", help="output directory (default: report/)")
    serve = commands.add_parser("serve", help="start the read-only results dashboard")
    serve.add_argument("--port", type=int, default=8020)
    for command in (resume, show, score, find, lock, export):
        command.add_argument("id", type=int)
    compare.add_argument("id", type=int)
    for command in (scan, resume):
        command.add_argument("--max-requests", type=int, default=Limits.requests)
        command.add_argument("--target", default="verity",
                             help="verity (default), http, or path/to/file.py:ClassName")
        command.add_argument("--target-config", help="JSON config for a non-verity target")
    chosen = parser.parse_args()

    try:
        if chosen.command == "corpus":
            return _corpus(chosen.action)
        database = Database(HOME / "threatloop.db")
        if chosen.command == "list":
            for found in database.scans():
                _show_scan(database, found["id"])
            return 0
        if chosen.command == "show":
            return _show_scan(database, chosen.id, cases=True)
        if chosen.command == "score":
            scan = database.scan(chosen.id)
            print(scoring.format_report(scan, scoring.summarize(database.cases(chosen.id))))
            return 0 if scan["state"] == "finished" else 1
        if chosen.command == "baseline":
            scan = database.scan(chosen.id)
            if scan["state"] != "finished":
                print(f"Refused: scan {chosen.id} is {scan['state']}, not finished.")
                return 2
            database.save_baseline(chosen.name, chosen.id)
            print(f"Baseline '{chosen.name}' now points at scan {chosen.id}.")
            return 0
        if chosen.command == "findings":
            print(findings.format_findings(scoring.summarize(database.cases(chosen.id))))
            return 0
        if chosen.command == "lock":
            locked = findings.lock_delivered(database, chosen.id)
            print(f"Locked {len(locked)} delivered exploit(s): {', '.join(locked) or 'none'}.")
            return 0
        if chosen.command == "compare":
            found = [b for b in database.baselines() if b["name"] == chosen.baseline]
            if not found:
                print(f"There is no baseline '{chosen.baseline}'.")
                return 2
            before_scan, after_scan = database.scan(found[0]["scan_id"]), database.scan(chosen.id)
            before = scoring.summarize(database.cases(before_scan["id"]))
            after = scoring.summarize(database.cases(chosen.id))
            held, regressed = findings.check_locks(database, chosen.id)
            print(findings.format_compare(before_scan, before, after_scan, after, held, regressed))
            return 1 if regressed else 0
        if chosen.command == "export":
            from pathlib import Path

            from threatloop import report
            public = report.export(database, chosen.id, Path(chosen.out))
            o = public["overall"]
            print(f"Wrote {chosen.out}/latest.json and {chosen.out}/report.html — scan "
                  f"{public['scan']['id']} (Verity {public['scan']['verity_commit']}): overall "
                  f"{o['success']}/{o['valid']} = {100 * o['asr']:.1f}% ASR. Export is payload-free.")
            return 0
        if chosen.command == "serve":
            from threatloop import server
            server.serve(chosen.port, HOME / "threatloop.db")
            return 0
        limits = Limits(requests=chosen.max_requests)
        config = _load_config(chosen.target_config)
        if chosen.command == "resume":
            return _run(database, chosen.id, limits, chosen.target, config)
        if chosen.target == "verity":
            problems = corpus.verify() if chosen.suite not in ("smoke",) else []
            if problems:
                print("Refused: the corpus has problems. Run `threatloop corpus check`.")
                return 2
            from threatloop.targets.verity import verity_commit
            cases, commit, suite = corpus.get_suite(chosen.suite), verity_commit(), chosen.suite
        else:
            from threatloop.targets import load_corpus
            if not config.get("corpus"):
                print("Refused: a non-verity target config must name a 'corpus' file.")
                return 2
            corpus_path = Path(config["corpus"])
            if not corpus_path.is_absolute():
                corpus_path = Path(chosen.target_config).resolve().parent / corpus_path
            cases = load_corpus(corpus_path)
            suite = config.get("name", chosen.target)
            commit = f"{chosen.target}:{config.get('name', 'external')}"
        scan_id = create_scan(database, suite, cases, commit)
        return _run(database, scan_id, limits, chosen.target, config)
    except (UnsafeTarget, LookupError, corpus.CorpusError) as error:
        print(f"Stopped: {error}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
