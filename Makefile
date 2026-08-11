.PHONY: install train attack detection incident posture check lint typecheck sec test evidence clean tf-plan tf-destroy
PY := .venv/bin/python

install:
	uv venv --python 3.13 .venv
	uv pip install --python .venv/bin/python -e ".[dev]" scikit-learn==1.8.0

train:
	PYTHONPATH=src $(PY) ml/train.py

attack:
	PYTHONPATH=src $(PY) attacks/backdoor_implant.py
	$(PY) attacks/run_artifact_attacks.py
	PYTHONPATH=src:. $(PY) attacks/composition_exfil.py

detection:
	PYTHONPATH=src:. $(PY) attacks/evaluate_detection.py

incident:
	PYTHONPATH=src:. $(PY) attacks/incident_scenario.py

posture:
	PYTHONPATH=src $(PY) -c "from pathlib import Path; from arsp.posture import generate_report; import json; print(json.dumps(generate_report(Path('run/registry/posture_report.json'))['summary']))"

evidence: train attack detection incident posture

lint:
	.venv/bin/ruff check src/ tests/ attacks/ ml/ service/

typecheck:
	.venv/bin/mypy src/arsp

sec:
	.venv/bin/bandit -r src/ -ll -q

test:
	$(PY) -m pytest -q

check: lint typecheck sec test

tf-plan:
	cd infra && tofu plan

tf-destroy:
	cd infra && tofu destroy

clean:
	rm -rf run __pycache__ .pytest_cache .mypy_cache .ruff_cache
