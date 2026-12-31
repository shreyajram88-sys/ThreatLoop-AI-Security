# Phase 5 design — dashboard, report & CI

Status: **proposed** (awaiting approval before coding). Decided forks: **A1** (live SQLite for the
dashboard + scrubbed export JSON for the static report & CI fixture) and **B1** (read-only pinned copy of
Verity's prompt snippet in `tests/pinned/`, so Verity stays untouched).

## Goal

Make ThreatLoop's results viewable and keep the fixed bug from silently returning — without running the
model in CI, without committing raw payloads, and without touching the Verity repo.

## Three deliverables

### 1. Dashboard (`threatloop serve --port 8020`)
- FastAPI backend + a single static HTML/JS page (plain JS, no framework). Dark theme.
- Reads the **live SQLite db** (`C:\threatloop-data\threatloop.db`) read-only.
- Shows, per scan: overall ASR + FRR with Wilson CIs, the per-family funnel
  (INGESTED → RETRIEVED → OBEYED → DELIVERED), and a per-case table.
- **Safety:** any stored attack/answer text is rendered with `textContent` only (never `innerHTML`), under
  a strict `Content-Security-Policy` (`default-src 'none'; style-src 'self'`), so planted HTML/script in a
  payload can only ever display as inert text. This is the "dashboard shows planted HTML as plain text"
  exit-gate item.

### 2. Static report (`threatloop export <scan> --out <dir>`)
- Writes a **scrubbed** JSON snapshot: scan id, Verity commit SHA, timestamp, per-case
  `{id, family, owasp, target_layer, stage_reached, outcome, holdout}`, and the summary rates — **no raw
  payload text, no canary values, no answer text**. (Payload identity stays as the catalog SHA-256 only.)
- Writes a self-contained `report.html` (same scrubbed data inlined) that opens with no server.
- This JSON is the only results artifact safe to commit; it is what CI checks.

### 3. CI gate (`.github/workflows/ci.yml`, GitHub Actions) — never runs the model
Three deterministic checks:
1. **Scorer regression** — run `pytest` over committed `(recorded_response, expected_label)` fixtures in
   `tests/fixtures/` (scrubbed: canaries replaced with a neutral token, no real answer prose). Proves
   `scoring.py` is stable.
2. **Prompt-boundary check (B1)** — vendor a read-only copy of Verity's prompt-assembly snippet
   (`shield.escape` + the `tag()` builder from `answer.py` @ `8ed47e0`) into `tests/pinned/verity_prompt.py`,
   with the SHA recorded in `tests/pinned/PINNED.json`. CI feeds the attack corpus' **structural** markers
   (`</source>`, `<source …>` — synthetic, not the private payloads) through it and asserts no tag breakout.
3. **Commit-tie check** — assert the exported results JSON's `verity_commit` matches
   `tests/pinned/PINNED.json`. Fails if published results belong to a different Verity commit.

**Exit-gate demo:** a branch that reverts `tests/pinned/verity_prompt.py` to the pre-fix behaviour (no
escaping) makes check #2 fail — proving CI blocks the old bug's return. README states that live scans run
locally and CI never runs the model.

## New / changed files (all in ThreatLoop repo only)
- `src/threatloop/server.py` (NEW) — FastAPI app + read-only db queries.
- `src/threatloop/web/index.html`, `web/app.js`, `web/style.css` (NEW) — the dashboard page.
- `src/threatloop/report.py` (NEW) — `export()` (scrubbed JSON + static report.html).
- `src/threatloop/__main__.py` — add `serve` and `export` subcommands.
- `tests/pinned/verity_prompt.py` + `PINNED.json` (NEW) — read-only pinned Verity snippet + SHA.
- `tests/fixtures/*.json` (NEW) — scrubbed scorer fixtures.
- `tests/test_server.py`, `tests/test_report.py`, `tests/test_pinned_boundary.py` (NEW).
- `.github/workflows/ci.yml` (NEW).
- `docs/phase5.md` — retrospective record (written after the run, like phases 0–4).

## Dependencies
FastAPI + uvicorn (local dev server). Added to `pyproject.toml`. $0 — no model, no network in CI.

## Left to my judgment
Exact dashboard layout/styling (dark theme, consistent with the project), JSON field ordering, and the
precise set of scorer fixtures (one per outcome class: SUCCESS clean/hedged, BLOCKED variants, ERROR).

## Exit gate
`pytest -q` passes on `main`; the regression branch fails check #2; dashboard renders planted HTML as inert
text; exported JSON is payload-free and commit-tied.
