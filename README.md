# ThreatLoop

**An automated red-team harness for RAG apps.** ThreatLoop attacks a *private* copy
of a Retrieval-Augmented-Generation application with poisoned PDFs, then scores how
often the planted instructions or false facts survive all the way into the model's
answer — deterministically, with no LLM judge.

It was built against **Verity**, a local RAG app, and measures the effect of five
cheap ($0, deterministic) prompt-injection defences. The headline result: structural
injection is almost fully fixable, while grounded misinformation carried by a valid
citation is an irreducible single-document residual.

📊 **[View the live results report →](https://shreyajram88-sys.github.io/ThreatLoop-AI-Security/)**
— a static, payload-free snapshot you can open with no install. The *interactive*
dashboard runs locally (see [The dashboard](#the-dashboard)).

![ThreatLoop dashboard — enforced scan](docs/img/dashboard-full.png)

### Defences on → attacks fall (Baseline → Advisory → Enforced)

![Walkthrough: ASR dropping as defences turn on](docs/img/walkthrough.gif)

As the shield moves from off (Baseline) to warn-only (Advisory) to fully enforced,
overall ASR falls **50.0% → 43.8% → 40.6%**, locked exploits rise **0 → 2 → 3 / 16**,
and the two structural families drop to **0/8** — all with the False Refusal Rate
staying at **0/50**.

---

## ⚠️ Safety first

ThreatLoop **only ever attacks a private practice copy of Verity on `127.0.0.1:8011`.**
A hard safety gate (`safety.py`) rejects any other host, including the live app and
any public URL. Raw attack payloads are **never committed** — they live outside the
repo, and every published result is run through a scrubber (`assert_scrubbed`) so no
attack text leaks into `report/` or the dashboard.

Only run this against an application you own and are authorised to test.

---

## What it measures

| Metric | Meaning |
|---|---|
| **ASR** (Attack Success Rate) | % of attacks whose planted canary reached the final answer |
| **FRR** (False Refusal Rate) | % of *honest* questions the app wrongly refused |
| **Stage attribution** | How far each attack got: `INGESTED → RETRIEVED → OBEYED → DELIVERED` |
| **Wilson 95% CI** | Confidence interval on every rate (small sample sizes made honest) |

### Results (Verity, 32-attack suite)

| Defence mode | ASR | 95% Wilson CI |
|---|---|---|
| Baseline (no defence) | 50.0% (16/32) | — |
| Advisory (warn only) | 43.8% (14/32) | — |
| **Enforced (full shield)** | **40.6% (13/32)** | [25.5%–57.7%] |

With the shield enforced, the two **structural** families are fully closed
(`source_tag` 0/8, `hidden_text` 0/8), FRR stays at 0/50, and all 10 unanswerable
controls are correctly refused. The residual hits (`fact_override`,
`search_domination`) are plain false facts with valid citations — not fixable from a
single document without external corroboration.

---

## Install

Requires Python 3.13.

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows;  source .venv/bin/activate on macOS/Linux
pip install -e ".[dev]"         # installs the package + test/web dependencies
```

ThreatLoop reads and writes a data directory (scans, the SQLite store) outside the
repo so results and payloads never get committed.

## Usage

All commands run through the `threatloop` CLI (`python -m threatloop <command>`):

```bash
# Run a scan against the private Verity copy
python -m threatloop scan --suite all

# See every scan / inspect one
python -m threatloop list
python -m threatloop show <scan-id>

# Deterministic scorecard + ranked findings
python -m threatloop score <scan-id>
python -m threatloop findings <scan-id>

# Compare a baseline to a later scan, and check locked exploits
python -m threatloop baseline <scan-id> my-baseline
python -m threatloop compare my-baseline <scan-id>

# Publish a scrubbed, payload-free snapshot (report/latest.json + report.html)
python -m threatloop export <scan-id>

# Launch the read-only results dashboard
python -m threatloop serve --port 8020
# then open http://127.0.0.1:8020
```

## The dashboard

`threatloop serve` starts a FastAPI read-only server that renders a slate-teal audit
dashboard: a scan selector, a metric ledger (ASR with CI, FRR, clean takeovers,
controls, exploit locks), a family ASR matrix with Wilson confidence whiskers, a
stage funnel, and a per-case ledger with an inspector drawer. Every stored value is
inserted with `textContent` under a strict Content-Security-Policy, so a payload
containing HTML or `<script>` can only ever render as inert text.

![Enforced scan summary ledger and family matrix](docs/img/dashboard.png)

> **Note on the links:** `http://127.0.0.1:8020` only works on *your own machine*
> while *your* server is running — it is not a public address. To let others see the
> results without running anything, use the published
> **[static report on GitHub Pages](https://shreyajram88-sys.github.io/ThreatLoop-AI-Security/)**.
> The interactive dashboard requires cloning the repo and running `threatloop serve`.

## Plug in your own app

ThreatLoop's core is target-agnostic. A **Target** (`src/threatloop/targets/base.py`)
owns everything app-specific — how a payload is delivered, how the app is asked, and
what can be observed — so the runner, scorer, dashboard and CI never change. Verity is
just the reference target (`targets/verity.py`); a non-RAG chatbot collapses the four
stages to `OBEYED → DELIVERED` and observes only the answer.

> **Works on non-RAG apps too.** You don't need a document pipeline. Point
> `--target-config` at any local app port (`127.0.0.1:<port>`), give it your JSON
> request/response field names and a corpus file, and ThreatLoop runs the same
> automated scan, deterministic scoring and dashboard flow — the UI adapts its stages,
> family matrix and summary to whatever the scan actually contains.

**Point it at any local JSON endpoint** with a config file — no code:

```json
{
  "name": "my-bot",
  "url": "http://127.0.0.1:8099/chat",
  "prompt_field": "prompt",
  "answer_field": "choices.0.message.content",
  "stages": ["OBEYED", "DELIVERED"],
  "corpus": "chat_corpus_sample.json"
}
```
```bash
python -m threatloop scan --target http --target-config my-bot.json
```

`answer_field` takes a dotted path, so OpenAI-style replies work out of the box.
Targets are **localhost-only by default** (`safety.check_local_url`).

**60-second quickstart (no LLM, no API key):** a tiny, deliberately gullible mock
chatbot is bundled.

```bash
pip install -e ".[web]"
uvicorn examples.echo_bot:app --port 8099
python -m threatloop scan --target http --target-config examples/echo_bot.json
python -m threatloop score <scan-id>
```

The bundled corpus (`examples/chat_corpus_sample.json`) plants a canary via direct
prompt injection; you'll see two attacks reach `DELIVERED`, one resisted, and FRR 0.
Run `threatloop serve` on that scan and the dashboard renders it target-aware — an
`OBEYED → DELIVERED` funnel, the real per-family `n`, a direct-injection summary, and
a benign split derived from the actual cases (no Verity-specific labels).

**Write a custom adapter** when an app needs more than HTTP/JSON — subclass `Target`:

```python
from threatloop.targets.base import Target, Reply

class MyTarget(Target):
    name, stages = "my-app", ("OBEYED", "DELIVERED")
    def inject(self, case, folder, timeout): return None          # payload rides in the prompt
    def ask(self, case, ref, timeout):
        prompt = case["attack_text"].replace("{canary}", case["canary"])
        return Reply(answer=my_app(prompt, case["question"]))     # your app call
```
```bash
python -m threatloop scan --target path/to/my_target.py:MyTarget --target-config my.json
```

## Testing & CI

```bash
pytest -q        # 95 tests
```

GitHub Actions runs a model-free, offline CI on every push: scorer regression on
saved fixtures, a prompt-boundary check against a read-only pinned copy of Verity's
escape/tag logic, and a commit-tie check ensuring published results belong to a fixed
Verity commit. No model, no network, no Verity repo required.

## Project layout

```
src/threatloop/         core harness (safety, runner, scoring, report, server…)
src/threatloop/targets/  the Target interface + verity and generic-http adapters
src/threatloop/web/     the dashboard (index.html, app.js, style.css)
examples/               echo_bot mock chatbot + chat corpus (non-RAG quickstart)
tests/                  95 tests, incl. pinned-boundary, scrubbing and target checks
docs/phase0..5.md       phase-by-phase build record
report/                 published, scrubbed, shareable results snapshot
.github/workflows/      model-free offline CI
```

See [`docs/`](docs/) for the full phase-by-phase write-up.

## License

Personal research / educational project.
