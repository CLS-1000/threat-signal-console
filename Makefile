# One-command setup and everyday tasks. Run `make help` for the list.
# Everything runs inside .venv, so nothing touches your system Python.

PYTHON ?= python3
VENV   := .venv
BIN    := $(VENV)/bin
DEMO   := demo-data

.DEFAULT_GOAL := help
.PHONY: help setup test lint check run ingest demo verify clean

help: ## List the tasks
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "} {printf "  make %-8s %s\n", $$1, $$2}'

$(BIN)/threat-signal-console: pyproject.toml
	$(PYTHON) -m venv $(VENV)
	$(BIN)/python -m pip install --quiet --upgrade pip
	$(BIN)/python -m pip install --quiet -e ".[dev]"
	@touch $@

setup: $(BIN)/threat-signal-console ## Create .venv and install the package with dev tools

test: setup ## Run the test suite
	$(BIN)/pytest

lint: setup ## Lint (ruff) and type check (mypy)
	$(BIN)/ruff check src tests examples
	$(BIN)/mypy

check: lint test ## Everything CI runs: lint, types, tests

ingest: setup ## Ingest the sources in config/sources.toml (live CISA KEV) into ./data
	$(BIN)/threat-signal-console ingest

run: setup ## Serve the console on http://127.0.0.1:8000 using ./data
	$(BIN)/threat-signal-console serve

demo: setup ## Load the synthetic example feeds into ./demo-data and serve them
	$(BIN)/threat-signal-console --data-dir $(DEMO) ingest --sources examples/sources.toml
	$(BIN)/threat-signal-console --data-dir $(DEMO) serve

verify: setup ## Check the audit log hash chain in ./data
	$(BIN)/threat-signal-console verify

clean: ## Remove .venv, caches and demo data (keeps ./data)
	rm -rf $(VENV) $(DEMO) .pytest_cache .ruff_cache .mypy_cache build dist src/*.egg-info
