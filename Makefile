.PHONY: install dev frontend-install frontend-build test test-live cov docker

install:            ## backend dependencies (use a virtualenv)
	pip install -r requirements-dev.txt

frontend-install:
	cd frontend && npm ci

frontend-build: frontend-install
	cd frontend && npm run build

dev:                ## API on :8000 (UI dev server: cd frontend && npm run dev)
	uvicorn app.main:app --app-dir backend --reload --port 8000

test:               ## unit + API tests (no network needed)
	pytest

test-live:          ## scan OWASP/NodeGoat for real (needs network)
	SECSCAN_RUN_NETWORK_TESTS=1 pytest tests/test_live_nodegoat.py -s

cov:
	pytest -o addopts="" --cov=app --cov-report=term-missing

docker:
	docker compose up --build
