# [Changelog]

All notable changes to this project are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-19

First release.

### Added
- End-to-end pipeline: CISA KEV and STIX 2.1 ingest, four transparent gates, the triage decision, analyst verdicts, calibration, and a hash-chained audit log with a rebuildable SQLite index.
- The console page and its API.
- Synthetic example feeds, and `examples/demo.py` (`make demo-report`): a headless demo that shows every decision path, records a verdict and checks the chain.
- One-command setup: `make setup`, `make test`, `make demo`, `make check` and friends (`make help`).
- CI: ruff (lint and format), mypy, tests on Python 3.11 to 3.13, and a fresh-clone job that runs the demo feeds end to end.
- Security: pinned `requirements*.lock`, Dependabot version updates into `develop`, `pip-audit` and `detect-secrets` checks, and `SECURITY.md`.
- README written from the code, plus CONTRIBUTING, Code of Conduct, issue and PR templates, and this changelog.
- Pre-commit hooks (`make hooks`), `.editorconfig` and `CODEOWNERS`.

[Unreleased]: https://github.com/CLS-1000/threat-signal-console/compare/v0.1.0...develop
[0.1.0]: https://github.com/CLS-1000/threat-signal-console/releases/tag/v0.1.0
