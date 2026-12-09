.PHONY: install test lint security audit smoke benchmark check

install:
	python -m pip install -r requirements-dev.txt -r requirements-hermes.txt

test:
	python -m pytest -q

lint:
	python -m ruff check .

security:
	python -m bandit -r app integrations

audit:
	python -m pip_audit -r requirements.txt -r requirements-hermes.txt

smoke:
	python -m scripts.smoke

benchmark:
	python -m scripts.benchmark

check: test lint security
