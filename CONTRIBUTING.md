# [Contributing]

Issues are welcome. Pull requests from outside the project are not accepted at this time.

## [What Helps]

**Bug reports.** Open an issue with the command you ran, what you expected and what happened. Include your Python version, your OS, and the output of `threat-signal-console status`.

**Triage problems.** If a signal landed in the wrong state, open an issue with the signal ID, the state and reason code it got, and the one you expected. Copy the gate detail from the inspector or from `GET /api/v1/signals/{id}`.

**Feed problems.** If a KEV or STIX feed fails to ingest or ingests wrong, include the source entry from your sources file and the ingest summary line. Don't attach private feeds.

**Security problems** go through private reporting, never a public issue. See [SECURITY.md](SECURITY.md).

## [Development]

```bash
make setup      # .venv with the pinned versions
make check      # ruff, mypy, pytest, pip-audit, detect-secrets: what CI runs
```

Work happens on a branch (`claude/*` or `agent/*` for agent work) and lands through a pull request into `develop`, never a direct push. CI must be green before merge. If a change moves what the console decides (a gate, a threshold, a mapping), say so in the PR and add a test at the boundary.

Never commit `.env`, keys, or anything from `data/`.
