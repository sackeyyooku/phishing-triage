.PHONY: setup test demo docs keys live check clean

setup:
	python3 -m venv .venv && .venv/bin/pip install -r requirements.txt

test:
	.venv/bin/python -m pytest

# Triage the synthetic samples with recorded demo intel (no API keys needed). Output: cases-demo/
demo:
	.venv/bin/python -m phishtriage triage samples --mode demo --out cases-demo --now 2026-11-13T09:00:00Z

# Regenerate the committed demo output in docs/demo (deterministic)
docs:
	rm -rf docs/demo
	.venv/bin/python -m phishtriage triage samples --mode demo --out docs/demo --formats md --now 2026-11-13T09:00:00Z

keys:
	.venv/bin/python -m phishtriage check-keys

# Triage your own reported emails in inbox/ using real lookups. Output: cases/
live:
	.venv/bin/python -m phishtriage triage inbox --mode live --out cases

check: test docs
	test -z "$$(git status --porcelain docs/demo)"

clean:
	rm -rf cases cases-demo .pytest_cache .cache
