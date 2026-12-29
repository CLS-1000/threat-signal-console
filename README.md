# [Threat Signal Console]

[![CI](https://github.com/CLS-1000/threat-signal-console/actions/workflows/ci.yml/badge.svg?branch=develop)](https://github.com/CLS-1000/threat-signal-console/actions/workflows/ci.yml)
[![Security](https://github.com/CLS-1000/threat-signal-console/actions/workflows/security.yml/badge.svg?branch=develop)](https://github.com/CLS-1000/threat-signal-console/actions/workflows/security.yml)
[![License: all rights reserved](https://img.shields.io/badge/license-all%20rights%20reserved-lightgrey)](LICENSE)
[![Version](https://img.shields.io/badge/dynamic/toml?url=https%3A%2F%2Fraw.githubusercontent.com%2FCLS-1000%2Fthreat-signal-console%2Fdevelop%2Fpyproject.toml&query=%24.project.version&label=version)](CHANGELOG.md)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)

> **[Early Development]** This project is still being built and tested. Features,
> results and documentation may change. Check anything important against the
> original source before relying on it.

Threat Signal Console is a local tool for triaging cyber threat signals. It collects items from threat intelligence feeds, groups related reports under a single subject, and evaluates each subject through four transparent gates. Every signal is then classified as escalated, watched, or dropped, and the console shows the reasoning, evidence, and sources behind each decision. Analysts record verdicts on the results, and the console measures its own accuracy against them.

The entire system runs on one machine. It consists of a single Python package, a SQLite index, and an append-only audit log, and its web page works offline without loading anything from a content delivery network.

## [Current Status]

The core pipeline is complete and covered by tests. Several capabilities that a shared or hosted deployment would need are not yet built, and the table below states the status of each area plainly.

| Area | Status |
|---|---|
| CISA KEV ingestion | Working. Tested against the live feed on 2026-11-14 and 2026-12-18. |
| STIX 2.1 ingestion from a URL or file | Working. Tested against the published MITRE ATT&CK for ICS bundle on 2026-12-27. The adapter reads structure rather than fully validating STIX. Relationships are read; sightings are not. |
| Four-gate scoring and triage decisions | Working. Deterministic and covered by tests. |
| Console page | Working. Verified in headless Chromium. |
| Analyst verdicts and calibration report | Working. |
| Hash-chained audit log, verification, and index rebuild | Working. |
| Login and access control | **Not built.** The API trusts any client that can reach it and accepts the analyst's name as given, so it should remain bound to `127.0.0.1`. |
| Scheduled ingestion | **Not built.** Ingestion runs on demand; use cron or a systemd timer to schedule it. |
| RSS and Atom advisory feeds | Working. Tested against the live CERT-FR alerts and Cisco advisories feeds on 2026-12-29. |
| TAXII, NVD, and other feed formats | **Not built.** Only the `kev`, `stix`, and `rss` adapters exist. |
| Deployment packaging (nginx, systemd, containers) | **Not built.** |
| Windows without WSL | Untested. Cross-process locking relies on `fcntl`, which is available only on POSIX systems. |

## [Getting Started]

The console requires Python 3.11 or newer, along with `git` and `make`. The following commands clone the repository, install the pinned dependencies into a local virtual environment, and start the console on a set of synthetic example feeds:

```bash
git clone https://github.com/CLS-1000/threat-signal-console
cd threat-signal-console
make setup
make demo
```

Once the server starts, open `http://127.0.0.1:8000` in a browser. Every item in the example feeds is fictional, and the server stops with `Ctrl+C`. To see the same triage results in the terminal without a browser, run `make demo-report`.

To work with real data instead, the following commands ingest entries added to the CISA KEV catalog in the last 30 days and then serve them:

```bash
make ingest
make run
```

Running `make help` lists every available task. For environments without `make`, the equivalent steps are:

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.lock && pip install --no-deps -e .
threat-signal-console --data-dir demo-data ingest --sources examples/sources.toml
threat-signal-console --data-dir demo-data serve --as-of 2026-11-11
```

## [Configuration]

The console is configured through a small number of command-line options, two of which can also be set as environment variables.

| Setting | Default | Purpose |
|---|---|---|
| `--data-dir` or `TSC_DATA_DIR` | `./data` | The folder that holds the audit log and its index. |
| `--sources` or `TSC_SOURCES` | `config/sources.toml` | The sources file that `ingest` reads. Because the default path is relative to the current folder, run the command from the repository root or pass the path explicitly. |
| `serve --host` | `127.0.0.1` | The address the server binds to. Since the API has no login, it should not be bound to a public address. |
| `serve --port` | `8000` | The port the server listens on. |
| `serve --as-of` | today | The date from which the age of an escalation is judged. It exists for dated example data, and `make demo` uses it. |

Each entry in the sources file defines an `id`, a `name`, a `kind` (`kev`, `stix`, or `rss`), a `tier` from 1 to 4, and either a `url` or a `path`. Paths are resolved relative to the folder containing the sources file. The optional `max_age_days` setting skips older items, and `enabled = false` turns a source off without removing it.

```bash
threat-signal-console ingest                      # ingest every enabled source
threat-signal-console ingest --source cisa-kev    # ingest one source, even if it is disabled
threat-signal-console ingest --file feed.json --kind stix --tier 3 --name "My feed"
```

Ingestion can be repeated safely. Items that have not changed are skipped, and an item whose content has changed is stored as a revision of the original observation, so an edited advisory is never counted as a second, independent report.

### [Advisory Feeds]

The `rss` kind reads RSS 2.0 and Atom feeds and files each item under the CVEs it names. Three rules keep these feeds from creating false spikes:

- **One feed is one voice.** However many items a feed publishes about a CVE, they count as one report, dated by the earliest.
- **Items that cite the KEV catalog are left out.** They usually exist because CISA added the CVE, so counting them would let the KEV listing corroborate itself.
- **Items that name no CVE, or more than 25, are left out.** The second kind is usually a monthly roundup.

Each ingest reports how many items were left out and why. The configured feeds are CERT-FR alerts and Cisco security advisories, both at Tier 2. CERT-FR writes in French, and its titles are shown as published.

## [Architecture]

The console processes data in a single, linear flow. Feed adapters read each source and produce observations; the pipeline groups those observations into signals; the gates score each signal; and the result is written to the audit log, from which the index, the API, and the console page all read.

```
sources.toml ──► ingest/kev.py, stix.py, rss.py ──► observations
                                                       │
                       pipeline.py: group by subject (CVE ID, or the STIX object itself)
                                                       │
                       gates.py: volume · velocity · credibility · novelty (textsim.py)
                                                       │
                              decision: ESCALATED / WATCHED / DROPPED + reason code
                                                       │
            store.py: data/audit_log.jsonl (append-only, hash-chained) ──► data/index.sqlite
                                                       │
               web/app.py (FastAPI) + web/static/index.html  ·  cli.py  ·  calibration.py
```

An **observation** is a single item from a single source, such as one KEV entry or one STIX object. A **signal** combines every observation that concerns the same subject. Because the gates score each signal as of its most recent observation, a second source reporting the same CVE updates the scores of the existing signal rather than creating a new one.

Threat entities are the exception. An attack pattern, campaign, infrastructure, intrusion set, malware, threat actor, or tool is always its own signal, even when its text names a CVE, so a group and its malware are never counted as extra reports of the vulnerability they use. Reports, indicators, incidents, and vulnerability objects that concern a single CVE still join that CVE's signal. Two feeds that describe the same group under different STIX IDs produce two signals, because names are not matched.

A **link** connects two signals. It comes either from a STIX relationship that a source published or from a CVE that one of the signals names, and the inspector lists it under "Linked signals". Links are context only: they never count as mentions and never change a score. A relationship is stored once both of its ends are stored, and until then each ingest reports it as waiting.

The repository is organized as follows:

```
config/sources.toml              sources to ingest
examples/                        synthetic feeds, the script that generates them, and the headless demo
src/threat_signal_console/
    ingest/                      kev.py, stix.py, and rss.py, one adapter per feed format
    gates.py                     the four gates and the decision rules
    textsim.py                   TF-IDF similarity for the novelty gate
    pipeline.py                  ingestion, storage, evaluation, thresholds, and verdicts
    calibration.py               triage accuracy measured against verdicts
    store.py                     audit log, hash chain, and SQLite index
    web/app.py                   the API
    web/static/index.html        the console page
    cli.py                       the command line
tests/                           the test suite
docs/draft-review.md             the claims of the first draft, and what changed
```

## [How Triage Works]

### [Source Tiers]

Each source is assigned a tier in the sources file. The tier reflects the operator's judgment of how authoritative the source is, and it determines how much weight the source carries in the volume and credibility gates.

| Tier | Meaning | Volume weight | Starting credibility |
|---|---|---|---|
| 1 | Authoritative catalog | 4 | 0.90 |
| 2 | Vendor or CERT advisory | 2 | 0.75 |
| 3 | Open-source reporting | 1 | 0.50 |
| 4 | Unverified chatter | 0.5 | 0.20 |

### [The Four Gates]

Each gate answers one question about a signal, produces a score between 0 and 1, and records the inputs it used so that the score can be traced.

| Gate | Question | How the score is calculated |
|---|---|---|
| 01 Volume | Is there enough reporting to warrant attention? | Mentions in the last 7 days, weighted by tier and divided by 4, with a maximum of 1. |
| 02 Velocity | Is reporting accelerating right now? | The z-score of mentions in the last 24 hours against the daily counts of the previous 7 days, divided by 3 and clamped between 0 and 1. The standard deviation has a floor of 1. |
| 03 Credibility | How far can the sourcing be trusted? | The starting credibility of the highest tier present, plus 0.05 for each additional independent source, up to a bonus of 0.10. |
| 04 Novelty | Does the signal add new information? | One minus the TF-IDF cosine similarity to the closest earlier signal from the last 30 days. The gate also lists any indicators that the closest signal lacks. |

### [The Decision]

The console applies the following rules in order, and the first rule that matches determines the outcome.

| # | Condition | State | Reason code |
|---|---|---|---|
| 1 | Volume is below the volume floor (0.50) | Dropped | `VOLUME_BELOW_FLOOR` |
| 2 | Credibility is below the provenance floor (0.40) | Dropped | `PROVENANCE_BELOW_FLOOR` |
| 3 | Similarity to an earlier signal is 0.85 or higher, with no new indicator | Dropped | `REDUNDANT` |
| 4 | Credibility and velocity both meet their pass marks (0.65 each) | Escalated | `PASSED_ALL_GATES` |
| 5 | Credibility meets its pass mark, and CISA KEV links the vulnerability to ransomware | Escalated | `KEV_RANSOMWARE` |
| 6 | Credibility meets its pass mark, and the KEV listing was at most 7 days old when the console first stored it | Escalated | `KEV_RECENT` |
| 7 | Credibility meets its pass mark, but velocity does not | Watched | `VELOCITY_BELOW_THRESHOLD` |
| 8 | Velocity meets its pass mark, but credibility does not | Watched | `CREDIBILITY_BELOW_THRESHOLD` |
| 9 | Neither meets its pass mark | Dropped | `BELOW_BOTH_THRESHOLDS` |

At the default settings, these rules have three practical consequences. First, a single mention from a Tier 1 or Tier 2 source clears the volume floor, while Tier 3 sources need two mentions in a week and Tier 4 sources need four. Second, Tier 4 chatter can reach a credibility of at most 0.30, so it can never clear the provenance floor on its own, regardless of how much of it there is. Third, a single mention never registers as a spike: it scores 0.33 on velocity, so a lone advisory is watched until a second report of the same CVE arrives within 24 hours.

Rules 5 and 6 are the exception to that third point. A KEV listing means that exploitation has been confirmed, so a recent or ransomware-linked listing stands in for the velocity gate. It does not excuse the volume, credibility, or novelty gates. Any other KEV entry with no further reporting is watched.

### [When an Escalation Stops Being Current]

An escalation is marked as aged once it is no longer news. A `KEV_RECENT` escalation ages when the listing is more than 7 days old, and every other escalation ages when nothing new has been observed for more than 30 days. Aged escalations are shown separately and are left out of the escalated count.

Aging is worked out when the signals are read. It does not change a signal's state, its scores, or the audit log, so a program that reads the log directly will still see `ESCALATED` and must judge the age for itself. For the same reason, `by_state` in the `status` output counts states as they were recorded.

### [Scoring Version]

Every evaluation and verdict records the version of the scoring rules it was made under. When the rules change, the next successful ingest re-scores the stored signals, and the calibration report measures only the verdicts made under the current version. Records written before versions existed count as version 1.

The gate constants are defined at the top of `src/threat_signal_console/gates.py`, and the default thresholds are defined in its `Thresholds` class. These values are reasonable starting points rather than tuned settings.

### [Adjusting Thresholds]

The pass marks for velocity and credibility can be adjusted from the console page. Moving a slider previews the effect by re-triaging the signals on screen without saving anything. Selecting "Save and re-triage" stores the new values, records who made the change, and logs a new evaluation for every signal whose state changed as a result. The remaining values, which are the volume floor, the provenance floor, the similarity ceiling, and the number of days a KEV listing counts as recent, are changed from the command line:

```bash
threat-signal-console thresholds
threat-signal-console thresholds --provenance-floor 0.45 --set-by matt
threat-signal-console thresholds --kev-recent-days 14 --set-by matt
```

## [Verdicts and Calibration]

From the inspector, an analyst can mark a signal as a **real threat** or as **noise**, or report that its source has the **wrong tier**. The console then determines the outcome by comparing the analyst's call with the state the signal was in at the time:

| | Analyst: real threat | Analyst: noise |
|---|---|---|
| Signal was escalated | True positive | False positive |
| Signal was not escalated | False negative | True negative |

Each verdict is stored together with the scores and thresholds that were in effect when it was recorded, and the most recent verdict on a signal is the one that counts.

The calibration panel, which is also available through `threat-signal-console calibrate`, reports the confusion matrix, precision, and recall, along with the reason codes under which misses occurred and the number of wrong-tier reports for each source. Once at least 20 signals have been judged, including at least 5 of each call, the panel also replays those signals under alternative pass marks and reports the combination with the best F1 score. That suggestion reflects how well the thresholds would have fit past verdicts rather than a forecast, and it is never applied automatically.

## [Audit Log]

The authoritative record of everything the console knows is `data/audit_log.jsonl`, an append-only file containing one JSON event per line. The event types are `OBSERVATION`, `RELATIONSHIP`, `EVALUATION`, `VERDICT`, `THRESHOLDS`, and `INGEST_RUN`, and each event carries a sequence number along with the SHA-256 hash of the line before it. The file `data/index.sqlite` is a queryable copy of the log, and it can be deleted and rebuilt from the log at any time.

```bash
threat-signal-console verify     # check the hash chain and compare the log with the index
threat-signal-console rebuild    # rebuild the index from the log
threat-signal-console status
```

The `verify` command exits with a non-zero status if any line has been edited, removed, or reordered, or if the log and the index disagree. If the process stops in the middle of a write, the next start replays any events the index missed and discards an incomplete final line.

The hash chain is designed to detect changes within the file, but it is not a signature: anyone able to rewrite the entire log could also rewrite the chain. Where that risk matters, keep a copy of the head hash, which the `status` command prints, in a separate location.

## [API]

When the server is running, interactive API documentation is available at `/docs`. The endpoints are summarized below.

| Method and path | Purpose |
|---|---|
| `GET /api/v1/signals` | Lists all signals with their scores, state, reason, and gate detail. The `?velocity=` and `?credibility=` parameters preview alternative pass marks. |
| `GET /api/v1/signals/{id}` | Returns a single signal with its observations, links, verdicts, and evaluation history. |
| `POST /api/v1/verdicts` | Records a verdict, given `signal_id`, `analyst_id`, `call` (`THREAT`, `NOISE`, or `WRONG_TIER`), and `notes`. |
| `GET /api/v1/verdicts` | Lists recent verdicts. |
| `GET` / `PUT /api/v1/thresholds` | Reads or saves thresholds. A `PUT` request requires `set_by`. |
| `GET /api/v1/calibration` | Returns the calibration report. |
| `GET /api/v1/audit`, `GET /api/v1/audit/{seq}` | Returns recent audit events, or a single event exactly as stored. |
| `GET /api/v1/status` | Returns counts, sources, the most recent ingestion, and the audit log's head hash. |

## [Testing and Quality Checks]

The test suite covers the gates, both feed adapters, the store, the pipeline, calibration, the API, and the headless demo. The full set of checks that continuous integration runs can also be run locally:

```bash
make test       # run the test suite
make check      # run every CI check: ruff, mypy, pytest, pip-audit, and detect-secrets
```

Continuous integration runs the tests on Python 3.11, 3.12, and 3.13, and a separate job clones the repository from scratch, follows the getting-started steps, and exercises the demo feeds end to end. Dependency versions are pinned in `requirements.lock` and `requirements-dev.lock`, and `make lock` regenerates both files from `pyproject.toml`.

## [Roadmap]

The following capabilities are planned, listed in approximate order of priority:

1. **Access control** for the API and the console page, so that the console can run somewhere other than `127.0.0.1`.
2. **Scheduled ingestion**, replacing the current practice of running `ingest` from cron or a systemd timer.
3. **Additional feed formats**, beginning with NVD and TAXII.
4. **Deployment packaging**, including a systemd unit and a container image.
5. **Tuned thresholds**, once enough analyst verdicts exist to calibrate against.

## [Related Work]

The CLS-1000 newsroom reads this console's `data/audit_log.jsonl` as data and verifies its hash chain on import. More information is available from the [CLS-1000 organization](https://github.com/CLS-1000).

## [Contributing and Security]

Guidance for reporting issues is in [CONTRIBUTING.md](CONTRIBUTING.md), and security problems should be reported privately as described in [SECURITY.md](SECURITY.md). Participation in the project is governed by the [Code of Conduct](CODE_OF_CONDUCT.md), and every release is documented in the [CHANGELOG](CHANGELOG.md).

## [License]

© Matthew J. Lakamp. All rights reserved. This is not open source; see
[`LICENSE`](LICENSE). Issues and data corrections are welcome; outside pull
requests are not accepted.
