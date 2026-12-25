# Vektor AI — developer tasks
.DEFAULT_GOAL := help
COMPOSE := docker compose -f deploy/docker-compose.yml

.PHONY: help install fmt fmt-check lint test check up down logs seed migrate worker api clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

install: ## Editable install with dev + ml extras
	pip install -e ".[dev,ml]"

fmt: ## Format code (ruff)
	ruff format backend tests
	ruff check --fix backend tests

fmt-check: ## Check formatting without writing
	ruff format --check backend tests

lint: ## Lint + type-check
	ruff check backend tests
	mypy backend/vektor

test: ## Run tests with coverage (skips integration)
	pytest -m "not integration"

test-all: ## Run every test including integration
	pytest

check: fmt-check lint test ## What CI runs

up: ## Start the full stack (docker compose)
	$(COMPOSE) up -d --build

down: ## Stop the stack
	$(COMPOSE) down

logs: ## Tail stack logs
	$(COMPOSE) logs -f

migrate: ## Apply DB migrations
	alembic -c backend/alembic.ini upgrade head

seed: ## Load demo workspace + sample findings
	$(COMPOSE) exec api python -m vektor.scripts.seed

api: ## Run the API locally
	vektor-api

worker: ## Run a scan worker locally
	vektor-worker

clean: ## Remove caches and build artifacts
	rm -rf .pytest_cache .mypy_cache .ruff_cache htmlcov .coverage dist build
	find . -type d -name __pycache__ -exec rm -rf {} +
