.PHONY: install train attack test lint typecheck sec check clean
PY := .venv/bin/python

install:
	uv venv --python 3.13 .venv
	uv pip install --python .venv/bin/python -e ".[dev]"

train:
	PYTHONPATH=src $(PY) ml/train.py

attack:
	PYTHONPATH=src $(PY) attacks/backdoor_implant.py
	$(PY) attacks/run_artifact_attacks.py
	PYTHONPATH=src $(PY) attacks/composition_exfil.py

test:
	$(PY) -m pytest -q

lint:
	.venv/bin/ruff check src/ tests/ attacks/ ml/

typecheck:
	.venv/bin/mypy src/arsp

sec:
	.venv/bin/bandit -r src/ -ll -q

check: lint typecheck test sec

clean:
	rm -rf run __pycache__ .pytest_cache .mypy_cache .ruff_cache
