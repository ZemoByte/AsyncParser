PYTHON ?= python3

.PHONY: check test smoke compile pip-check assets gold safety freeze doctor coverage

check: test smoke compile pip-check assets gold safety freeze doctor

test:
	$(PYTHON) tests/run_tests.py

smoke:
	$(PYTHON) tests/test_cli_smoke.py

compile:
	$(PYTHON) -m compileall -q Tools tests

pip-check:
	$(PYTHON) -m pip check

assets:
	$(PYTHON) Tools/Models/validate_assets.py

gold:
	$(PYTHON) tests/test_gold_scorer.py

safety:
	$(PYTHON) Tools/Audit/safety_audit.py

freeze:
	$(PYTHON) Tools/Pipeline/run.py --freeze

doctor:
	$(PYTHON) -m Tools.Registry doctor

coverage:
	$(PYTHON) -m coverage run -m unittest discover -s tests -p 'test_*.py'
	$(PYTHON) -m coverage report
