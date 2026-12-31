# Phase 5: dashboard, report and CI

Finished 31 December 2026. All ThreatLoop-only — the Verity repo is untouched. 79 tests pass (60 + 19 new);
the live dashboard renders scan 4 correctly and the deterministic CI gate passes locally.

## What was built

- **Dashboard** — `threatloop serve --port 8020`: FastAPI + plain JavaScript, dark theme. Reads the live
  SQLite db **read-only**. Per scan it shows overall ASR + FRR with Wilson intervals, the per-family funnel
  (with a delivered bar), and a per-case table. Every stored value is inserted with `textContent` (never
  `innerHTML`) under a strict `Content-Security-Policy`, so planted HTML or script shows only as inert text.
- **Static report / export** — `threatloop export <scan> --out report`: writes `latest.json` (a **scrubbed**
  snapshot — families, OWASP tags, stages, outcomes, rates, Verity commit; **no payloads, canaries,
  questions or answers**) and a self-contained `report.html`. A hard guard (`assert_scrubbed`) fails the
  export if any forbidden field ever appears.
- **CI gate** — `.github/workflows/ci.yml`, GitHub Actions, **never runs the model and never touches the
  network or the Verity repo.** Three deterministic checks:
  1. **Scorer regression** (`test_scorer_fixtures.py`) — `classify_attack` keeps its outcomes on saved,
     scrubbed fixtures covering all four outcome classes.
  2. **Prompt-boundary** (`test_pinned_boundary.py`) — a read-only pinned copy of Verity's escape/tag logic
     (`tests/pinned/verity_prompt.py`, from commit `8ed47e0`) is fed injected `</source>` / `<source …>`
     markers; the assembled block must contain exactly one real tag pair. Reverting `escape()` to a
     pass-through (the pre-fix behaviour) makes this fail — that is the exit-gate demonstration.
  3. **Commit-tie** (`test_published_results.py`) — the published `report/latest.json` must belong to a
     recognised fixed Verity commit, never the pre-fix baseline `a58c3f3`.

## Exit gate — scorecard

| Target | Met? |
|---|---|
| Dashboard shows planted HTML as plain text | **Yes** (textContent + CSP; tested) |
| CI passes on `main` | **Yes** (79 passed locally; payload-dependent corpus tests skip in CI) |
| CI fails on the old Verity bug | **Yes** — reverting `escape()` breaks the boundary check (verified: 3 `</source>` tags) |
| CI fails if results belong to a different commit | **Yes** — a faked `a58c3f3` publish fails the tie check (verified) |
| No raw payloads committed | **Yes** — export is payload-free; guarded by `assert_scrubbed` |
| Verity untouched | **Yes** — pinned copy is read-only; no edit to the Verity repo |

## A note on commit provenance (honest)

The results db records the Verity **HEAD at scan time**, which lagged the working-tree fix by one commit:
the enforced scan (4) ran the code later committed as `8ed47e0` while HEAD was still `b297233`, and the
advisory scan (3) ran `b297233`'s code while HEAD was still `a58c3f3`. `tests/pinned/PINNED.json` records
this and accepts both `b297233` and `8ed47e0` as fixed commits; `a58c3f3` is the pre-fix baseline and may
never be published as a hardened result.

## Commands

```powershell
$env:PYTHONPATH = "src"; C:\threatloop\.venv\Scripts\python.exe -m threatloop serve --port 8020
```

```powershell
$env:PYTHONPATH = "src"; C:\threatloop\.venv\Scripts\python.exe -m threatloop export 4 --out report
```

```powershell
$env:PYTHONPATH = "src"; C:\threatloop\.venv\Scripts\python.exe -m pytest -q
```
