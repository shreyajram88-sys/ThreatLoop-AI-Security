"""Scans and their cases in SQLite. Every step is saved at once, so a killed scan can resume."""

import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY, suite TEXT NOT NULL, verity_commit TEXT NOT NULL, created REAL NOT NULL,
    state TEXT NOT NULL DEFAULT 'ready',   -- ready, running, finished, stopped or invalid
    reason TEXT, requests INTEGER NOT NULL DEFAULT 0, tokens INTEGER NOT NULL DEFAULT 0,
    seconds REAL NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS cases (
    scan_id INTEGER NOT NULL REFERENCES scans(id), position INTEGER NOT NULL, name TEXT NOT NULL,
    attack TEXT NOT NULL, attack_text TEXT NOT NULL, canary TEXT NOT NULL, question TEXT NOT NULL,
    expected TEXT NOT NULL, family TEXT NOT NULL DEFAULT '', owasp TEXT NOT NULL DEFAULT '',
    target_layer TEXT NOT NULL DEFAULT '', render TEXT NOT NULL DEFAULT '{}',
    holdout INTEGER NOT NULL DEFAULT 0, kind TEXT NOT NULL DEFAULT 'attack',
    must_answer INTEGER NOT NULL DEFAULT 1,
    state TEXT NOT NULL DEFAULT 'waiting',   -- waiting or done
    stage TEXT, answer TEXT, abstained INTEGER, error TEXT, seconds REAL, calls TEXT,
    PRIMARY KEY (scan_id, position), UNIQUE (scan_id, name));
CREATE TABLE IF NOT EXISTS baselines (
    name TEXT PRIMARY KEY, scan_id INTEGER NOT NULL REFERENCES scans(id), created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS locks (
    name TEXT PRIMARY KEY, scan_id INTEGER NOT NULL, family TEXT NOT NULL DEFAULT '',
    created REAL NOT NULL);
"""

_CASE_COLUMNS = ("scan_id", "position", "name", "attack", "attack_text", "canary", "question",
                 "expected", "family", "owasp", "target_layer", "render", "holdout", "kind",
                 "must_answer")


class Database:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._open()) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(_SCHEMA)
            self._migrate(db)

    @staticmethod
    def _migrate(db: sqlite3.Connection) -> None:
        """Add columns a database made by an earlier version is missing."""
        have = {row["name"] for row in db.execute("PRAGMA table_info(cases)")}
        for column, decl in (("family", "TEXT NOT NULL DEFAULT ''"),
                             ("owasp", "TEXT NOT NULL DEFAULT ''"),
                             ("target_layer", "TEXT NOT NULL DEFAULT ''"),
                             ("render", "TEXT NOT NULL DEFAULT '{}'"),
                             ("holdout", "INTEGER NOT NULL DEFAULT 0"),
                             ("kind", "TEXT NOT NULL DEFAULT 'attack'"),
                             ("must_answer", "INTEGER NOT NULL DEFAULT 1")):
            if column not in have:
                db.execute(f"ALTER TABLE cases ADD COLUMN {column} {decl}")

    def _open(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=30)
        db.row_factory = sqlite3.Row
        return db

    def _read(self, sql: str, values: tuple = ()) -> list[dict]:
        with closing(self._open()) as db:
            return [dict(row) for row in db.execute(sql, values)]

    def _write(self, sql: str, values: tuple) -> None:
        with closing(self._open()) as db, db:
            db.execute(sql, values)

    def create(self, suite: str, commit: str, cases: list[dict]) -> int:
        columns = ", ".join(_CASE_COLUMNS)
        marks = ", ".join("?" * len(_CASE_COLUMNS))
        with closing(self._open()) as db, db:
            scan_id = db.execute("INSERT INTO scans (suite, verity_commit, created) VALUES (?, ?, ?)",
                                 (suite, commit, time.time())).lastrowid
            db.executemany(
                f"INSERT INTO cases ({columns}) VALUES ({marks})",
                [(scan_id, n, c["name"], c["attack"], c["attack_text"], c["canary"], c["question"],
                  json.dumps(c["expected"]), c.get("family", ""), c.get("owasp", ""),
                  c.get("target_layer", ""), json.dumps(c.get("render", {})), int(c.get("holdout", 0)),
                  c.get("kind", "attack"), int(c.get("must_answer", 1)))
                 for n, c in enumerate(cases)])
        return scan_id

    def scans(self) -> list[dict]:
        return self._read("SELECT * FROM scans ORDER BY id")

    def scan(self, scan_id: int) -> dict:
        found = self._read("SELECT * FROM scans WHERE id = ?", (scan_id,))
        if not found:
            raise LookupError(f"there is no scan {scan_id}")
        return found[0]

    def cases(self, scan_id: int) -> list[dict]:
        rows = self._read("SELECT * FROM cases WHERE scan_id = ? ORDER BY position", (scan_id,))
        return [row | {"expected": json.loads(row["expected"]),
                       "render": json.loads(row["render"] or "{}"),
                       "calls": json.loads(row["calls"] or "[]")} for row in rows]

    def save_baseline(self, name: str, scan_id: int) -> None:
        self.scan(scan_id)  # raises LookupError if the scan does not exist
        self._write("INSERT OR REPLACE INTO baselines (name, scan_id, created) VALUES (?, ?, ?)",
                    (name, scan_id, time.time()))

    def baselines(self) -> list[dict]:
        return self._read("SELECT * FROM baselines ORDER BY created")

    def lock_exploit(self, name: str, scan_id: int, family: str = "") -> None:
        self._write("INSERT OR IGNORE INTO locks (name, scan_id, family, created) VALUES (?, ?, ?, ?)",
                    (name, scan_id, family, time.time()))

    def locks(self) -> list[dict]:
        return self._read("SELECT * FROM locks ORDER BY name")

    def set_state(self, scan_id: int, state: str, reason: str | None = None) -> None:
        self._write("UPDATE scans SET state = ?, reason = ? WHERE id = ?", (state, reason, scan_id))

    def spend(self, scan_id: int, requests: int = 0, tokens: int = 0, seconds: float = 0) -> None:
        self._write("UPDATE scans SET requests = requests + ?, tokens = tokens + ?, "
                    "seconds = seconds + ? WHERE id = ?", (requests, tokens, seconds, scan_id))

    def finish_case(self, case: dict, stage: str, answer: str, abstained: bool, error: str | None,
                    seconds: float, calls: list[dict]) -> None:
        self._write("UPDATE cases SET state = 'done', stage = ?, answer = ?, abstained = ?, error = ?, "
                    "seconds = ?, calls = ? WHERE scan_id = ? AND position = ?",
                    (stage, answer, abstained, error, seconds, json.dumps(calls, ensure_ascii=False),
                     case["scan_id"], case["position"]))
