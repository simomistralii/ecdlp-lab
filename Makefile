# Every target here is exactly what CI runs, so a green `make all` means a green CI.
.PHONY: all install lint format typecheck test verify bench docs clean

all: lint typecheck test verify

install:
	pip install -e ".[dev]"

lint:
	ruff check ecdlp tests benchmarks examples
	ruff format --check ecdlp tests benchmarks examples

format:
	ruff format ecdlp tests benchmarks examples
	ruff check --fix ecdlp tests benchmarks examples

typecheck:
	mypy ecdlp

test:
	pytest -q --cov=ecdlp --cov-report=term-missing

verify:
	python benchmarks/verify.py --instances 100

bench:
	python benchmarks/bench.py

docs:
	mkdocs build --strict

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache htmlcov dist build site .coverage coverage.xml
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
