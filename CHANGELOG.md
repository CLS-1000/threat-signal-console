# [Changelog]

All notable changes to this project are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- **KEV listing rule.** A credible CISA KEV entry escalates without a velocity spike if it was at most 7 days old when first stored (`KEV_RECENT`) or is linked to ransomware (`KEV_RANSOMWARE`). The number of days is set with `thresholds --kev-recent-days`.
- **Aging.** Escalations that are no longer current are marked as aged and left out of the escalated count. The audit log is not changed.
- **Scoring version** on every evaluation and verdict. Stored signals are re-scored on the next ingest after the rules change, and calibration measures only verdicts made under the current version.
- **Advisory feeds.** A new `rss` source kind reads RSS 2.0 and Atom. CERT-FR alerts and Cisco security advisories are enabled in `config/sources.toml`. Items that only repeat a KEV listing are left out, and a feed that repeats itself counts once.
- **Linked signals.** STIX relationships are stored and shown in the inspector and the API, together with signals that name the same CVE. Links never change a score.
- `serve --as-of`, which judges ages from a fixed date so that dated example data displays as intended.

### Changed
- **Threat entities are separate signals.** Attack patterns, campaigns, infrastructure, intrusion sets, malware, threat actors, and tools no longer merge into the signal of a CVE they name. Entities merged by an earlier version are separated on the next successful ingest.
- **License** changed from Apache-2.0 to all rights reserved. Copies already obtained under Apache-2.0 keep those terms.

### Fixed
- A revised item that names a different CVE now moves to that CVE's signal instead of staying with the old one.

## [0.1.0] - 2026-12-19

This first release delivers the complete triage pipeline, from feed ingestion through analyst review, along with the tooling, testing, and documentation needed to run it reliably.

### Added
- **Ingestion** from the CISA Known Exploited Vulnerabilities catalog and from STIX 2.1 bundles, supplied either as a URL or as a local file.
- **Triage** through four transparent gates (volume, velocity, credibility, and novelty), followed by a deterministic decision that classifies each signal as escalated, watched, or dropped and records the reason.
- **Analyst review**, in which verdicts are recorded against each signal and a calibration report measures triage accuracy against them.
- **An audit trail** consisting of an append-only, hash-chained log and a SQLite index that can be rebuilt from it at any time.
- **A console page and API** that run locally without any external dependencies.
- **Synthetic example feeds** and a headless demo (`make demo-report`) that exercises every decision path, records a verdict, and verifies the hash chain.
- **One-command setup** through `make setup`, together with tasks for testing, running the demo, and running every quality check (see `make help`).
- **Continuous integration** covering formatting, linting, and type checks, tests on Python 3.11 through 3.13, and a job that verifies a fresh clone works end to end.
- **Security safeguards**, including pinned dependency versions, weekly Dependabot updates, dependency vulnerability audits, secret scanning, and a security policy.
- **Documentation and project guidelines**, comprising a README written from the code, contributing guidelines, a code of conduct, issue and pull request templates, pre-commit hooks, an `.editorconfig`, and a `CODEOWNERS` file.

[Unreleased]: https://github.com/CLS-1000/threat-signal-console/compare/v0.1.0...develop
[0.1.0]: https://github.com/CLS-1000/threat-signal-console/releases/tag/v0.1.0
