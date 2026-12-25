# API reference

Base URL: `/` · Interactive docs: `/docs` (Swagger) and `/redoc`. All `/api/*`
routes except login require a Bearer token.

## Auth

| Method | Path | Body | Notes |
| --- | --- | --- | --- |
| `POST` | `/api/auth/login` | `{email, password}` | Returns `{access_token, token_type, expires_in}`. |
| `GET` | `/api/auth/me` | — | Current user. |

```bash
TOKEN=$(curl -s localhost:8000/api/auth/login \
  -H 'content-type: application/json' \
  -d '{"email":"operator@vektor.local","password":"vektor-demo"}' | jq -r .access_token)
```

## Workspaces

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/api/workspaces` | List. |
| `POST` | `/api/workspaces` | Create. Body includes `scope_in`, `scope_out`, `authorization_ref`. |
| `GET` | `/api/workspaces/{slug}` | Detail. |
| `GET` | `/api/workspaces/{slug}/stats` | Counts (assets, findings, scans, critical, high). |
| `GET` | `/api/workspaces/{slug}/assets` | Discovered + seeded assets. |

## Scans

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/api/workspaces/{slug}/scans` | List scans. |
| `POST` | `/api/workspaces/{slug}/scans` | Launch. **Requires `authorized: true`.** Out-of-scope target → `422`. |
| `GET` | `/api/workspaces/{slug}/scans/{id}` | Scan detail + progress. |
| `POST` | `/api/workspaces/{slug}/scans/{id}/cancel` | Revoke a running/queued scan. |
| `WS` | `/ws/scans/{id}/console` | Live console lines: `{ts, level, text}`. |

```bash
curl -s localhost:8000/api/workspaces/acme-corp-q2/scans \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"target":"api.acme.com","mode":"normal","authorized":true}'
```

A launch against an out-of-scope target is refused:

```json
// POST ... {"target":"evil.com","mode":"recon","authorized":true}  →  422
{ "detail": "Target 'evil.com' rejected: no in-scope rule matched target" }
```

## Findings & triage

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/api/workspaces/{slug}/findings` | Filters: `severity`, `status`, `limit`. Sorted by AI score. |
| `GET` | `/api/workspaces/{slug}/findings/summary` | Triage KPIs + model version/accuracy. |
| `GET` | `/api/workspaces/{slug}/findings/chains` | Correlated attack chains. |
| `PATCH` | `/api/workspaces/{slug}/findings/{id}/status?new_status=confirmed` | Update status. |

## Reports

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/api/workspaces/{slug}/reports` | List. |
| `POST` | `/api/workspaces/{slug}/reports` | Generate. Body: `{report_type, framework, context}`. |
| `GET` | `/api/workspaces/{slug}/reports/{id}` | Fetch report Markdown. |

## Forecast

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/api/workspaces/{slug}/forecast?horizon=30` | Risk trajectory, trending CVEs, asset exposure. |

## System

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/healthz` | Liveness. |
| `GET` | `/readyz` | Readiness (checks DB). |
