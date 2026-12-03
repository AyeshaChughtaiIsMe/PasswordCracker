# Developer shortcuts. Run `make help` for the list.
.DEFAULT_GOAL := help
PY ?= python

.PHONY: help install test cov lint demo audit clean

help:  ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  %-10s %s\n", $$1, $$2}'

install:  ## Install the package with dev extras (pytest + ruff)
	$(PY) -m pip install -e ".[dev]"

test:  ## Run the full test suite
	$(PY) -m pytest

cov:  ## Run tests with a coverage report
	$(PY) -m pytest --cov=passwordCracker --cov-report=term-missing

lint:  ## Lint with ruff
	$(PY) -m ruff check passwordCracker tests examples

demo:  ## Run the end-to-end demo
	$(PY) examples/demo.py

audit:  ## Audit the bundled synthetic breach dump
	$(PY) -m passwordCracker audit --credentials examples/breach_dump.txt \
		--attack dict --wordlist wordlists/common.txt

clean:  ## Remove caches and build artifacts
	rm -rf .pytest_cache .ruff_cache .coverage htmlcov build dist *.egg-info
	rm -f wordlists/rainbow_md5.json
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
