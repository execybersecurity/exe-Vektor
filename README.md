<div align="center">

<img src="frontend/static/logo.svg" alt="Vektor AI" width="72" height="72" />

# Vektor AI

### Intelligence-First Offensive Security Platform

Orchestrate 90+ reconnaissance and vulnerability tools, auto-triage findings with ML,
forecast your attack surface, and narrate pentest reports with retrieval-augmented LLMs —
all inside isolated, authorization-gated engagement workspaces.

[![CI](https://github.com/exe-cybersecurity/vektor-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/exe-cybersecurity/vektor-ai/actions/workflows/ci.yml)
[![Security Scan](https://github.com/exe-cybersecurity/vektor-ai/actions/workflows/security.yml/badge.svg)](https://github.com/exe-cybersecurity/vektor-ai/actions/workflows/security.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-00e5c3.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-3a86ff.svg)](https://www.python.org/downloads/)
[![Code style: ruff](https://img.shields.io/badge/code%20style-ruff-8b5cf6.svg)](https://github.com/astral-sh/ruff)

</div>

---

> ⚠️ **Authorized use only.** Vektor AI actively probes network and web targets. You may only
> scan assets you own or have **explicit written permission** to test. Every scan is gated by a
> per-workspace scope allow-list and an authorization attestation. See [`docs/responsible-use.md`](docs/responsible-use.md)
> and [`SECURITY.md`](SECURITY.md).

## Table of contents

- [What it is](#what-it-is)
- [Architecture](#architecture)
- [Feature tour](#feature-tour)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Scan modes](#scan-modes)
- [The AI layer](#the-ai-layer)
- [API](#api)
- [Project layout](#project-layout)
- [Development](#development)
- [Deployment](#deployment)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)

## What it is

Vektor AI is a self-hostable platform that sits **above** the sprawl of open-source security
tooling. Instead of running `nmap`, `amass`, `nuclei`, `zap` and three dozen others by hand and
drowning in raw output, you point Vektor at an authorized target, pick a scan mode, and it:

1. **Orchestrates** the right tools in the right order across a pool of containerized workers.
2. **Normalizes** every tool's output into a single `Finding` schema stored in Postgres.
3. **Triages** findings with a trained classifier that scores exploit probability and
   de-duplicates / suppresses false positives.
4. **Correlates** findings into multi-step **attack chains** (e.g. SSL-VPN RCE → exposed Redis → lateral RCE).
5. **Forecasts** how your attack surface risk will evolve over the next 30 days with an LSTM model
   fed by live NVD / Exploit-DB feeds.
6. **Narrates** executive, technical, and compliance reports with a retrieval-augmented LLM that is
   grounded strictly in your own scan data.

It is built for **bug-bounty hunters, red teams, and pentest consultancies** who run many parallel
engagements and need state, history, and explainable prioritization — not another wall of logs.

Vektor AI is a product of **.exe Cybersecurity Solutions**.

## Architecture

```
                         ┌─────────────────────────────────────────────┐
                         │                Web UI (SPA)                  │
                         │   Dashboard · Workspaces · Console · Triage  │
                         │     Report Narrator · Attack Forecast        │
                         └───────────────────────┬─────────────────────┘
                                                 │ REST + WebSocket
                         ┌───────────────────────▼─────────────────────┐
                         │               FastAPI API                    │
                         │   auth · workspaces · scans · findings ·     │
                         │   reports · forecast · scope guard           │
                         └───┬───────────────┬──────────────────┬───────┘
                             │               │                  │
                   ┌─────────▼──────┐  ┌─────▼──────┐   ┌───────▼────────┐
                   │   PostgreSQL   │  │   Redis    │   │   AI services  │
                   │  (findings,    │  │  (broker + │   │  triage ·      │
                   │   workspaces)  │  │   cache +  │   │  forecast ·    │
                   │                │  │   pubsub)  │   │  narrator(RAG) │
                   └────────────────┘  └─────┬──────┘   └────────────────┘
                                             │ Celery
                            ┌────────────────▼─────────────────┐
                            │          Scan worker pool          │
                            │  recon · ports · web · vuln · osint│
                            │  tool adapters → ScopeGuard →      │
                            │  normalizer → findings             │
                            └────────────────────────────────────┘
```

Full detail in [`docs/architecture.md`](docs/architecture.md).

## Feature tour

| Module | What it does |
| --- | --- |
| **Dashboard** | Live intelligence overview: critical/high counts, attack-surface coverage, active workers, 30-day risk preview. |
| **Workspaces** | Isolated engagement environments with their own scope, assets, findings, and tool config. Full state preservation across scans. |
| **Scan Console** | Configure and launch scans across 9 modes; watch a live, streamed worker console; manage the scan queue. |
| **Threat Triage** | ML-scored findings, SHAP explanations, exploit-probability, and detected attack chains with pivot analysis. |
| **Report Narrator** | RAG-grounded report generation (Executive, Technical, Remediation, Compliance) in NIST / MITRE / OWASP / PCI frameworks. |
| **Attack Forecast** | LSTM-based 30-day risk trajectory, trending-CVE weaponization ETAs, and per-asset exposure predictions. |
| **Settings** | AI model selection (self-hosted vs API), integrations (Slack, Jira, SIEM, Burp, Nessus), CI/CD and deployment config. |

## Quick start

### With Docker Compose (recommended)

```bash
git clone https://github.com/exe-cybersecurity/vektor-ai.git
cd vektor-ai
cp .env.example .env            # then edit secrets
make up                         # builds + starts api, worker, db, redis, ui
make seed                       # load demo workspace + sample findings
```

Open **http://localhost:8080** for the UI and **http://localhost:8000/docs** for the API.

Default demo login (change it immediately): `operator@vektor.local` / `vektor-demo`.

### Local (without Docker)

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,ml]"
docker compose up -d db redis          # just the stateful services
export $(grep -v '^#' .env | xargs)
alembic -c backend/alembic.ini upgrade head
vektor-api          # starts the API on :8000
# in another shell:
vektor-worker       # starts a Celery scan worker
# serve the UI:
python -m http.server 8080 --directory frontend
```

> The scan workers shell out to real security tools. Without them installed, scans run in
> **simulation mode** (realistic synthetic output) so you can develop the full pipeline on any
> machine. Install the tool belt with `scripts/install_tools.sh` on a dedicated scanning host.

## Configuration

All config is environment-driven (12-factor) and validated by `pydantic-settings`. See
[`.env.example`](.env.example) for the complete annotated list. Highlights:

| Variable | Default | Notes |
| --- | --- | --- |
| `VEKTOR_DATABASE_URL` | `postgresql+asyncpg://vektor:vektor@db:5432/vektor` | Async SQLAlchemy URL. |
| `VEKTOR_REDIS_URL` | `redis://redis:6379/0` | Broker + cache + pubsub. |
| `VEKTOR_SECRET_KEY` | _(required)_ | JWT signing key. Generate with `openssl rand -hex 32`. |
| `VEKTOR_SCAN_SIMULATION` | `auto` | `auto` \| `always` \| `never`. `auto` simulates any tool not on `PATH`. |
| `VEKTOR_ALLOW_EXTERNAL_LLM` | `false` | When false, the narrator only uses self-hosted models (see Settings). |
| `VEKTOR_ANTHROPIC_API_KEY` | _(empty)_ | Used by the Report Narrator when external LLMs are allowed. |

## Scan modes

`normal · recon · stealth · web · osint · fullportonly · vuln · bruteforce · airstrike`

Each mode is a declarative pipeline of tool stages defined in
[`backend/vektor/scanners/profiles.py`](backend/vektor/scanners/profiles.py). Details, tool mapping,
and noise/safety characteristics are in [`docs/scan-modes.md`](docs/scan-modes.md).

## The AI layer

Three independent models, all explainable and all overridable in Settings:

- **Triage classifier** — gradient-boosted model over CVE metadata + finding features, outputs an
  exploit-probability and severity; SHAP values explain each score. Ships with a trained baseline
  and a reproducible training pipeline.
- **Attack-surface forecast** — LSTM time-series model projecting a workspace risk score 30 days
  out, fed by historical findings and live NVD/Exploit-DB trend features.
- **Report Narrator** — retrieval-augmented generation grounded in the workspace's own findings.
  Runs against a self-hosted model by default; Anthropic / OpenAI backends are opt-in.

See [`docs/ai-models.md`](docs/ai-models.md) for training, evaluation, and the grounding contract.

## API

OpenAPI docs are served at `/docs` (Swagger) and `/redoc`. A concise reference lives in
[`docs/api.md`](docs/api.md). Everything the UI does is a public, authenticated REST/WebSocket call.

## Project layout

```
vektor-ai/
├── backend/vektor/        # FastAPI app, models, scanners, AI, workers
├── frontend/              # Single-page UI (the dashboard)
├── tests/                 # unit + integration test suites
├── deploy/                # docker, docker-compose, Helm chart, raw k8s
├── docs/                  # architecture, API, deployment, AI, responsible use
├── scripts/               # tool install, seeding, model training
└── .github/               # CI, security scanning, release, templates
```

## Development

```bash
make install     # editable install with dev + ml extras
make fmt         # ruff format + import sort
make lint        # ruff + mypy
make test        # pytest with coverage
make check       # fmt-check + lint + test (what CI runs)
```

Pre-commit hooks (`pre-commit install`) run ruff, mypy, and `gitleaks` on every commit.

## Deployment

- **Docker Compose** — single-host, batteries included (`deploy/docker-compose.yml`).
- **Helm** — production Kubernetes chart with HPA, secrets, and worker autoscaling
  (`deploy/helm/vektor`).
- **Raw manifests** — plain k8s YAML (`deploy/k8s`).

Hardening, secrets management (Vault), and scaling guidance in [`docs/deployment.md`](docs/deployment.md).

## Roadmap

See [the issues board](https://github.com/exe-cybersecurity/vektor-ai/issues) and
[`CHANGELOG.md`](CHANGELOG.md). Near-term: agentic recon planner, Kubernetes operator,
multi-tenant RBAC, and a findings-diffing engine for continuous engagements.

## Contributing

Contributions are welcome — read [`CONTRIBUTING.md`](CONTRIBUTING.md) and
[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) first. All PRs run the full `make check` suite plus
Semgrep, Trivy, and Gitleaks in CI.

## License

Apache License 2.0 — see [`LICENSE`](LICENSE). © 2026 .exe Cybersecurity Solutions.

> Vektor AI doctrine, inherited from the AAPT framework: **"AI suggests. Humans approve. Systems evolve."**
"# exe-Vektor" 
