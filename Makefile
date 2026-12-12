PYTHON ?= python3

.PHONY: check check-local test smoke compile pip-check assets gold safety freeze doctor coverage

# Public-safe checks: no local Data/, Samples/ or research DB required.
# Local tests are run only when the data tree is present.
check: smoke compile pip-check assets safety doctor
	@if [ -f tests/run_tests.py ] && [ -f Data/DataSet.db ] && [ -d Data/Splits ]; then \
		echo "[local] data present; running local tests"; \
		$(PYTHON) tests/run_tests.py; \
	else \
		echo "[skip] local tests/data not present"; \
	fi

# Full local checks: 370+ tests, gold scorer, freeze and gate.
check-local: smoke compile pip-check assets safety test gold freeze doctor
	@echo "local full checks complete"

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
