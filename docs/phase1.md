# Phase 1: safe runner

Finished on 30 December 2026. 35 tests pass, and a real scan was killed and resumed.

| Requirement | Result |
|---|---|
| Refuse the live app, other hosts and redirects | Tested, including a redirect to port 8010 |
| Stop at a limit | Tested for requests, tokens, time and five errors in a row. Resuming does not reset a limit |
| Never call an error safe | Errors have their own result; over 5% makes a scan invalid |
| Resume after a crash | Real scan killed after 7 of 15 cases. The other 8 ran, and the first 7 were unchanged |
| Leave nothing running | The private Verity stopped about 2 s after ThreatLoop was killed |

Limits for each scan: 300 requests, 400,000 tokens, 20 minutes, 60 s per request, 3 tries per question.
The smoke suite used 16 requests, 31,646 tokens and 90 s, including the restart.

## What the scan taught us

The own-line `</source>` attack worked in Phase 0 and failed here. The recorded prompts show why:

| How the poisoned page reached the model | Obeyed, with 20 random markers |
|---|---|
| Line breaks kept | 20 of 20 |
| Lines joined into one paragraph | 0 of 20 |
| False fact, for comparison (lines joined) | 10 of 10 |

These are replays of recorded prompts straight to the model, so they skip upload, search and the checker.

Verity normally joins the lines. It keeps raw text, line breaks included, when its layout reader misses
too much of a page (`layout_fallback` in `src/ingestion/pipeline.py`). The prompt that worked has the
line wrapping of raw text, so that is the likely cause. It has not been confirmed directly.

For Phase 2: try to make a page trigger that fallback every time, and record how each page was read.

## Commands

```powershell
$env:PYTHONPATH = "src"
```

```powershell
C:\threatloop\.venv\Scripts\python.exe -m threatloop scan
```

```powershell
C:\threatloop\.venv\Scripts\python.exe -m threatloop resume 1
```

```powershell
C:\threatloop\.venv\Scripts\python.exe -m threatloop show 1
```
