# One-command setup and everyday tasks. Run `make help` for the list.
# Everything runs inside .venv, so nothing touches your system Python.

PYTHON ?= python3
VENV   := .venv
BIN    := $(VENV)/bin
DEMO   := demo-data
# The example feeds are dated, so the demo judges their age from then.
DEMO_DATE := 2026-11-11

.DEFAULT_GOAL := help
.PHONY: help setup test lint format hooks audit secrets check lock run ingest demo demo-report verify clean

help: ## List the tasks
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "} {printf "  make %-8s %s\n", $$1, $$2}'

$(BIN)/threat-signal-console: pyproject.toml requirements-dev.lock
	$(PYTHON) -m venv $(VENV)
	$(BIN)/python -m pip install --quiet --upgrade pip
	$(BIN)/python -m pip install --quiet -r requirements-dev.lock
	$(BIN)/python -m pip install --quiet --no-deps -e .
	@touch $@

setup: $(BIN)/threat-signal-console ## Create .venv and install the pinned versions in requirements-dev.lock

test: setup ## Run the test suite
	$(BIN)/pytest

lint: setup ## Check formatting, lint (ruff) and types (mypy)
	$(BIN)/ruff format --check src tests examples
	$(BIN)/ruff check src tests examples
	$(BIN)/mypy

format: setup ## Format the code (ruff format) and apply safe lint fixes
	$(BIN)/ruff format src tests examples
	$(BIN)/ruff check --fix src tests examples

hooks: setup ## Install the pre-commit hooks
	$(BIN)/pre-commit install

audit: setup ## Check the pinned dependencies for known vulnerabilities
	$(BIN)/pip-audit -r requirements.lock -r requirements-dev.lock

secrets: setup ## Scan tracked files for secrets against .secrets.baseline
	git ls-files -z | xargs -0 $(BIN)/detect-secrets-hook --baseline .secrets.baseline

check: lint test audit secrets ## Everything CI runs

lock: ## Re-pin requirements*.lock from pyproject.toml (needs uv)
	uv pip compile pyproject.toml --universal --python-version 3.11 -q -o requirements.lock --custom-compile-command "make lock"
	uv pip compile pyproject.toml --extra dev --universal --python-version 3.11 -q -o requirements-dev.lock --custom-compile-command "make lock"

ingest: setup ## Ingest the sources in config/sources.toml (live CISA KEV) into ./data
	$(BIN)/threat-signal-console ingest

run: setup ## Serve the console on http://127.0.0.1:8000 using ./data
	$(BIN)/threat-signal-console serve

demo: setup ## Load the synthetic example feeds into ./demo-data and serve them
	$(BIN)/threat-signal-console --data-dir $(DEMO) ingest --sources examples/sources.toml
	$(BIN)/threat-signal-console --data-dir $(DEMO) serve --as-of $(DEMO_DATE)

demo-report: setup ## Headless demo on the synthetic feeds: triage table, a verdict, chain check
	$(BIN)/python examples/demo.py

verify: setup ## Check the audit log hash chain in ./data
	$(BIN)/threat-signal-console verify

clean: ## Remove .venv, caches and demo data (keeps ./data)
	rm -rf $(VENV) $(DEMO) .pytest_cache .ruff_cache .mypy_cache build dist src/*.egg-info
