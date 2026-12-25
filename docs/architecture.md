# Architecture

Vektor AI is a modular, horizontally-scalable platform. The API is stateless; all
state lives in Postgres and Redis, so you scale the API and the worker pool
independently.

## Components

| Component | Tech | Responsibility |
| --- | --- | --- |
| **API** | FastAPI (async) | Auth, CRUD, scan dispatch, scope enforcement, report/forecast endpoints, WebSocket console. |
| **Worker pool** | Celery + Redis | Executes scan pipelines, normalizes output, runs triage + correlation, persists findings. |
| **Database** | PostgreSQL | Workspaces, assets, scans, findings, attack chains, reports, audit log. |
| **Cache / broker** | Redis | Celery broker + result backend, and pub/sub for live console streaming. |
| **AI layer** | scikit-learn / heuristic / RAG | Triage classifier, LSTM forecast, report narrator. In-process libraries, not a separate service. |
| **UI** | Static SPA | Dashboard, workspaces, console, triage, narrator, forecast, settings. |

## Request lifecycle: launching a scan

```
UI ──POST /api/workspaces/{slug}/scans──▶ API
                                          │ 1. load workspace + scope
                                          │ 2. ScopeGuard.authorize(target)   ← rejects out-of-scope (422)
                                          │ 3. persist Scan(queued) + audit event
                                          │ 4. run_scan.delay(scan_id)         ← Celery
                                          ▼
                                        Worker
                                          │ 5. Scan(running)
                                          │ 6. ScanEngine runs the mode profile stage by stage
                                          │      each stage: ScopeGuard re-check → tool/simulate → normalize
                                          │      console lines ──▶ Redis pub/sub ──▶ WebSocket ──▶ UI
                                          │ 7. TriageEngine scores each finding (+ SHAP-style explanation)
                                          │ 8. correlate_chains() links multi-step paths
                                          │ 9. persist findings + chains, Scan(completed)
```

## Key design decisions

- **Scope is enforced twice.** The API rejects out-of-scope targets before dispatch,
  and the engine re-checks every *discovered* asset before following it. A recon
  stage that finds `internal.other-tenant.com` will not be scanned.
- **Simulation is first-class.** Any tool missing from `PATH` is simulated with
  realistic output (`VEKTOR_SCAN_SIMULATION=auto`). The whole pipeline — triage,
  correlation, forecast, reporting — runs on a laptop with zero tools installed.
- **The AI layer degrades gracefully.** Trained model artifacts are optional; when
  absent, an explainable heuristic stands in so the platform always produces scores.
- **Loot is sensitive by default.** Logs are redacted; the narrator is self-hosted
  unless an operator explicitly opts into an external LLM.
- **Everything is audited.** Scans, rejections, status changes, and report generation
  write to an append-only `audit_events` table.

## Data model (abridged)

```
User ───owns──▶ Workspace ──1:N──▶ Asset
                    │
                    ├──1:N──▶ Scan ──1:N──▶ Finding ──N:1──▶ AttackChain
                    ├──1:N──▶ Report
                    └──1:N──▶ ForecastSnapshot
AuditEvent (append-only, references workspace by slug)
```

## Scaling

- **API**: stateless; scale replicas behind a load balancer.
- **Workers**: scale by queue depth. The Helm chart ships an HPA on CPU; swap in a
  KEDA `ScaledObject` on Redis queue length for event-driven scaling.
- **Postgres/Redis**: use managed services in production (`externalDatabaseUrl`,
  `externalRedisUrl`).
