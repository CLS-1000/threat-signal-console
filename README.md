# [Threat Signal Console]

[![CI](https://github.com/CLS-1000/threat-signal-console/actions/workflows/ci.yml/badge.svg?branch=develop)](https://github.com/CLS-1000/threat-signal-console/actions/workflows/ci.yml)
[![Security](https://github.com/CLS-1000/threat-signal-console/actions/workflows/security.yml/badge.svg?branch=develop)](https://github.com/CLS-1000/threat-signal-console/actions/workflows/security.yml)
[![License: Apache-2.0](https://img.shields.io/github/license/CLS-1000/threat-signal-console)](LICENSE)
[![Version](https://img.shields.io/badge/dynamic/toml?url=https%3A%2F%2Fraw.githubusercontent.com%2FCLS-1000%2Fthreat-signal-console%2Fdevelop%2Fpyproject.toml&query=%24.project.version&label=version)](CHANGELOG.md)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)

A console for triaging cyber threat signals. It pulls items from threat feeds, groups them by what they are about, scores each group through four gates, and sorts it into **escalated**, **watched** or **dropped**. For every signal it shows why it landed there, the evidence behind it and where that evidence came from. Analysts record verdicts, and the console measures its own triage against them.

It runs locally: one Python package, one SQLite file, one append-only log. The page needs no internet connection and loads nothing from a CDN.

## [What Works and What Doesn't]

| Area | State |
|---|---|
| Ingest: CISA KEV catalog | Works. Tested against the live feed on 2026-11-14 and 2026-12-18. |
| Ingest: STIX 2.1 bundles from a URL or file | Works on the bundled synthetic feeds and in tests. Not yet run against a third-party production feed. It is a structural reader, not a full STIX validator, and it does not follow relationship objects. |
| Four gates and the triage decision | Works. Deterministic; covered by tests. |
| Console page | Works. Checked in headless Chromium. |
| Analyst verdicts and calibration report | Works. |
| Audit log with hash chain, verify, rebuild | Works. |
| Login / access control | **Not built.** The API trusts whoever can reach it and takes the analyst's name on their word. Keep it on `127.0.0.1`. |
| Scheduled ingest | **Not built.** Ingest runs when you run the command. Use cron or a systemd timer. |
| TAXII, NVD, RSS and other feed types | **Not built.** Only `kev` and `stix` adapters exist. |
| Deployment (nginx, systemd, containers) | **Not built.** |
| Windows without WSL | Untested. Cross-process locking uses `fcntl`, which is POSIX-only. |

## [Quickstart]

You need Python 3.11 or newer, `git` and `make`.

```bash
git clone https://github.com/CLS-1000/threat-signal-console
cd threat-signal-console
make setup      # creates .venv and installs the pinned versions
make demo       # loads the synthetic example feeds and serves them
```

Then open `http://127.0.0.1:8000`. Everything in the example feeds is made up. Stop the server with `Ctrl+C`.

To use real data (the CISA KEV catalog, entries added in the last 30 days):

```bash
make ingest
make run
```

`make help` lists every task. Without `make`, the same steps are:

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.lock && pip install --no-deps -e .
threat-signal-console --data-dir demo-data ingest --sources examples/sources.toml
threat-signal-console --data-dir demo-data serve
```

## [Configuration]

| Setting | Default | What it does |
|---|---|---|
| `--data-dir` or `TSC_DATA_DIR` | `./data` | Where the audit log and its index live. |
| `--sources` or `TSC_SOURCES` | `config/sources.toml` | The sources file `ingest` reads. The default is relative to the current folder, so run from the repository root or pass the path. |
| `serve --host` | `127.0.0.1` | The API has no login. Don't bind it to a public address. |
| `serve --port` | `8000` | |

Each source in the sources file has an `id`, a `name`, a `kind` (`kev` or `stix`), a `tier` (1 to 4), and a `url` or a `path`. Paths resolve against the sources file's folder. `max_age_days` skips older items, and `enabled = false` turns a source off.

```bash
threat-signal-console ingest                      # every enabled source
threat-signal-console ingest --source cisa-kev    # one source (also runs it if disabled)
threat-signal-console ingest --file feed.json --kind stix --tier 3 --name "My feed"
```

Running ingest again is safe. Unchanged items are skipped. An item whose content changed is stored as a revision of the same observation, so an edited advisory does not count as a second mention.

## [Architecture]

```
sources.toml ──► ingest/kev.py, ingest/stix.py ──► observations
                                                       │
                       pipeline.py: group by subject (CVE ID, else the STIX object)
                                                       │
                       gates.py: volume · velocity · credibility · novelty (textsim.py)
                                                       │
                              decision: ESCALATED / WATCHED / DROPPED + reason code
                                                       │
            store.py: data/audit_log.jsonl (append-only, hash-chained) ──► data/index.sqlite
                                                       │
               web/app.py (FastAPI) + web/static/index.html  ·  cli.py  ·  calibration.py
```

An **observation** is one item from one source: one KEV entry, one STIX object. A **signal** is every observation about the same subject. Gates score the signal as of its newest observation, so a second source reporting the same CVE changes the scores of the signal that is already there.

```
config/sources.toml              sources to ingest
examples/                        synthetic feeds and the script that makes them
src/threat_signal_console/
    ingest/                      kev.py, stix.py: one adapter per feed format
    gates.py                     the four gates and the decision rules
    textsim.py                   TF-IDF similarity for the novelty gate
    pipeline.py                  ingest → store → evaluate; thresholds; verdicts
    calibration.py               triage measured against verdicts
    store.py                     audit log, hash chain, SQLite index
    web/app.py                   API
    web/static/index.html        the console page
    cli.py                       command line
tests/                           the test suite
docs/draft-review.md             what the first draft claimed, and what changed
```

## [How Triage Works]

### [Source Tiers]

You assign each source a tier in the sources file. It is your judgment of that source.

| Tier | Meaning | Volume weight | Starting credibility |
|---|---|---|---|
| 1 | Authoritative catalog | 4 | 0.90 |
| 2 | Vendor or CERT advisory | 2 | 0.75 |
| 3 | Open-source reporting | 1 | 0.50 |
| 4 | Unverified chatter | 0.5 | 0.20 |

### [The Four Gates]

Each gate gives a score from 0 to 1 and records the inputs it used.

| Gate | Question | Score |
|---|---|---|
| 01 Volume | Is there enough reporting to bother with? | Mentions in the last 7 days, weighted by tier, divided by 4, capped at 1. |
| 02 Velocity | Is reporting spiking right now? | z-score of mentions in the last 24 hours against the daily counts of the 7 days before, divided by 3, clamped to 0–1. The standard deviation is floored at 1. |
| 03 Credibility | How far can the sourcing be trusted? | Starting credibility of the best tier, plus 0.05 for each additional independent source, up to +0.10. |
| 04 Novelty | Does this add anything? | 1 minus the text similarity (TF-IDF cosine) to the closest earlier signal seen in the last 30 days. Also lists indicators the closest signal lacks. |

### [The Decision]

Rules are checked in this order and the first match wins.

| # | Condition | State | Reason code |
|---|---|---|---|
| 1 | Volume under the volume floor (0.50) | Dropped | `VOLUME_BELOW_FLOOR` |
| 2 | Credibility under the provenance floor (0.40) | Dropped | `PROVENANCE_BELOW_FLOOR` |
| 3 | Similarity at or over 0.85 to an earlier signal, with no new indicator | Dropped | `REDUNDANT` |
| 4 | Credibility and velocity both meet their pass marks (0.65 each) | Escalated | `PASSED_ALL_GATES` |
| 5 | Credibility meets its pass mark, velocity doesn't | Watched | `VELOCITY_BELOW_THRESHOLD` |
| 6 | Velocity meets its pass mark, credibility doesn't | Watched | `CREDIBILITY_BELOW_THRESHOLD` |
| 7 | Neither meets its pass mark | Dropped | `BELOW_BOTH_THRESHOLDS` |

What this means in practice, at the defaults:

- One Tier 1 or Tier 2 mention clears the volume floor. Tier 3 needs two mentions in a week; Tier 4 needs four.
- Tier 4 chatter tops out at 0.30 credibility, so it can never clear the provenance floor on its own, however loud it gets.
- **A single mention is never a spike.** One KEV entry with no other reporting scores 0.33 on velocity and lands on the watch list. It escalates when a second source reports the same CVE within 24 hours. With KEV as the only source, expect everything to be watched.

The gate constants are at the top of `src/threat_signal_console/gates.py`, and the threshold defaults are in its `Thresholds` class. They are starting values, not tuned ones.

### [Thresholds]

The two pass marks (velocity, credibility) can be moved from the page. Dragging a slider is a **preview**: it re-triages on screen and saves nothing. "Save and re-triage" stores the new pass marks, logs who changed them, and logs a new evaluation for every signal whose state changed. The three fixed values (volume floor, provenance floor, similarity ceiling) change from the command line:

```bash
threat-signal-console thresholds
threat-signal-console thresholds --provenance-floor 0.45 --set-by matt
```

## [Verdicts and Calibration]

In the inspector, an analyst calls a signal a **real threat**, **noise**, or flags a **wrong source tier**. The console works out the outcome itself from the state the signal was in:

| | Analyst: real threat | Analyst: noise |
|---|---|---|
| Was escalated | True positive | False positive |
| Was not escalated | False negative | True negative |

Each verdict is stored with the scores and thresholds in force at that moment. The newest verdict on a signal is the one that counts.

The calibration panel (and `threat-signal-console calibrate`) reports the confusion matrix, precision, recall, which reason codes the misses fall under, and wrong-tier reports per source. Once there are at least 20 judged signals, with 5 or more of each call, it replays the judged signals under other pass marks and reports the pair with the best F1. That is a fit to past verdicts, not a forecast, and it is never applied automatically.

## [Audit Log]

Everything the console knows is in `data/audit_log.jsonl`: one JSON event per line, append-only. Event types are `OBSERVATION`, `EVALUATION`, `VERDICT`, `THRESHOLDS` and `INGEST_RUN`. Each event carries a sequence number and the SHA-256 of the line before it.

`data/index.sqlite` is a queryable copy. It can be deleted and rebuilt from the log.

```bash
threat-signal-console verify     # check the hash chain and compare the log with the index
threat-signal-console rebuild    # rebuild the index from the log
threat-signal-console status
```

`verify` exits non-zero if a line was edited, removed or reordered, or if the log and index disagree. If the process dies mid-write, the next start replays what the index missed and drops a half-written final line.

The hash chain detects changes inside the file. It is not a signature: someone who can rewrite the whole log can rewrite the chain. If that matters, keep a copy of the head hash (`status` prints it) somewhere else.

## [API]

Interactive docs are at `/docs` when the server is running.

| Method and path | Purpose |
|---|---|
| `GET /api/v1/signals` | All signals with scores, state, reason and gate detail. `?velocity=` and `?credibility=` preview other pass marks. |
| `GET /api/v1/signals/{id}` | One signal with its observations, verdicts and evaluation history. |
| `POST /api/v1/verdicts` | Record a verdict: `signal_id`, `analyst_id`, `call` (`THREAT`, `NOISE`, `WRONG_TIER`), `notes`. |
| `GET /api/v1/verdicts` | Recent verdicts. |
| `GET` / `PUT /api/v1/thresholds` | Read or save thresholds. `PUT` needs `set_by`. |
| `GET /api/v1/calibration` | The calibration report. |
| `GET /api/v1/audit`, `GET /api/v1/audit/{seq}` | Recent audit events, or one event as stored. |
| `GET /api/v1/status` | Counts, sources, last ingest, audit log head. |

## [Tests and Checks]

```bash
make test       # pytest: the gates, both adapters, the store, the pipeline, calibration and the API
make check      # what CI runs: ruff, mypy, pytest, pip-audit, detect-secrets
```

CI runs the tests on Python 3.11, 3.12 and 3.13, plus a fresh-clone job that follows the quickstart and exercises the demo feeds end to end. Dependency versions are pinned in `requirements.lock` and `requirements-dev.lock`; `make lock` re-pins them from `pyproject.toml`.

## [Roadmap]

Not built yet, in rough order of need:

1. **Access control** for the API and page, so it can run somewhere other than `127.0.0.1`.
2. **Scheduled ingest** (today: run `ingest` from cron or a systemd timer).
3. **More feed types**: TAXII, NVD, RSS.
4. **Deployment** packaging (systemd unit, container).
5. **Tuned thresholds**, once enough analyst verdicts exist to calibrate against.

## [Related]

The CLS-1000 newsroom reads this console's `data/audit_log.jsonl` as data, checking its hash chain on import. See the [CLS-1000 organization](https://github.com/CLS-1000).

## [Contributing and Security]

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) and the [Code of Conduct](CODE_OF_CONDUCT.md). Changes are listed in the [CHANGELOG](CHANGELOG.md).

## [License]

Apache License 2.0. See [`LICENSE`](LICENSE).
