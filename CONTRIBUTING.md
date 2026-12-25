# Contributing to Vektor AI

Thanks for your interest in improving Vektor AI. This document explains how to get set up, the
standards we hold code to, and how to propose changes.

## Code of conduct

This project adheres to the [Contributor Covenant](CODE_OF_CONDUCT.md). By participating you are
expected to uphold it.

## Ground rule: authorized use only

Any contribution that is primarily designed to enable **unauthorized** access, to evade lawful
authorization controls, or to weaponize the platform against non-consenting targets will be
rejected. New scanner adapters must wrap established, legitimate open-source tooling and must route
every target through `ScopeGuard`. See [`SECURITY.md`](SECURITY.md).

## Getting set up

```bash
git clone https://github.com/exe-cybersecurity/vektor-ai.git
cd vektor-ai
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,ml]"
pre-commit install
docker compose up -d db redis
alembic -c backend/alembic.ini upgrade head
make test
```

## Development workflow

1. Create a branch from `main`: `git checkout -b feat/my-feature` (we use
   [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `docs:`,
   `refactor:`, `test:`, `chore:`).
2. Make your change with tests.
3. Run `make check` locally — it must pass (ruff format, ruff lint, mypy, pytest).
4. Push and open a PR against `main` using the PR template.
5. CI runs the full suite plus Semgrep, Trivy, and Gitleaks. All checks must be green.
6. A maintainer reviews. Squash-merge is the default.

## Coding standards

- **Python 3.11+**, fully type-annotated. `mypy --strict` on the `vektor` package.
- **ruff** for formatting and linting (config in `pyproject.toml`).
- Async-first: API and DB access use `async`/`await`. Blocking tool execution lives in Celery
  workers, never in request handlers.
- Public functions get docstrings; modules get a one-line purpose header.
- No secrets, tokens, or real target data in the repo, tests, or fixtures.

## Adding a scanner adapter

1. Subclass `ScannerAdapter` in `backend/vektor/scanners/adapters/`.
2. Implement `build_command()`, `parse(raw) -> list[RawFinding]`, and declare `tool_name`,
   `category`, and `simulate()` (synthetic output for environments without the tool).
3. Register it in `backend/vektor/scanners/registry.py`.
4. Add it to the relevant profiles in `profiles.py`.
5. Add unit tests under `tests/unit/scanners/` covering both `parse` and `simulate`.

## Tests

- Unit tests must not touch the network or require external tools.
- Integration tests use a disposable Postgres/Redis via `docker compose` and are marked
  `@pytest.mark.integration`.
- Target coverage: **>= 85%** for the `vektor.core`, `vektor.scanners`, and `vektor.ai` packages.

## Reporting bugs / requesting features

Use the issue templates under `.github/ISSUE_TEMPLATE/`.
