.PHONY: db-up db-down db-status db-logs db-init-roles test-bank test-bank-postgres gen-contracts agent-test agent-run

PYTHON ?= python3

db-up:
	docker compose up -d postgres

db-down:
	docker compose down

db-status:
	docker compose ps postgres

db-logs:
	docker compose logs --tail=50 postgres

db-init-roles:
	docker compose exec -T postgres bash /opt/finguard/db/init_roles.sh

test-bank:
	cd services/bank && pytest -v

test-bank-postgres:
	sh -c 'set -a; if [ -f .env ]; then . ./.env; fi; set +a; exec "$$1" services/bank/scripts/run_postgres_tests.py' _ "$(PYTHON)"

gen-contracts:
	$(PYTHON) scripts/gen-contracts.py

agent-test:
	cd services/agent && pytest -v

agent-run:
	cd services/agent && $(PYTHON) -m uvicorn app.main:create_app --factory --host 127.0.0.1 --port $${AGENT_PORT:-8001}
