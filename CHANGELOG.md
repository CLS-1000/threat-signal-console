# [Changelog]

All notable changes to this project are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- One-command setup: `make setup`, `make test`, `make demo`, `make check` and friends (`make help`).
- CI: ruff, mypy, tests on Python 3.11 to 3.13, and a fresh-clone job that runs the demo feeds end to end.
- Security: pinned `requirements*.lock`, Dependabot version updates into `develop`, `pip-audit` and `detect-secrets` checks, and `SECURITY.md`.
- README rewritten from the code, plus CONTRIBUTING, Code of Conduct, issue and PR templates, and this changelog.
- `examples/demo.py` (`make demo-report`): a headless demo on the synthetic feeds that shows every decision path, records a verdict and checks the chain.
- Pre-commit hooks (`make hooks`), `.editorconfig` and `CODEOWNERS`.

### Changed
- `pydantic` is now a declared dependency (it was already imported directly).
- Code formatted with `ruff format`; CI now checks formatting.
- Package metadata uses `license-files` (setuptools 77+), replacing the deprecated license table.

## [0.1.0] - 2026-11-17

### Added
- End-to-end pipeline: CISA KEV and STIX 2.1 ingest, four transparent gates, the triage decision, analyst verdicts, calibration, and a hash-chained audit log with a rebuildable SQLite index.
- The console page and its API.
- Synthetic example feeds.
