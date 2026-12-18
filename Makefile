.PHONY: install test coverage lint security audit smoke benchmark check

install:
	python -m pip install -r requirements-dev.txt -r requirements-hermes.txt

test:
	python -m pytest -q

coverage:
	python -m pytest -q --cov=app --cov-report=term-missing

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

check: coverage lint security
