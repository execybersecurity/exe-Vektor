# Deployment

## Docker Compose (single host)

```bash
cp .env.example .env            # set VEKTOR_SECRET_KEY at minimum
make up                         # db, redis, api (migrates), 2 workers, ui
make seed                       # demo workspace + findings
```

- UI: http://localhost:8080 · API: http://localhost:8000/docs
- The API container runs `alembic upgrade head` on start.

## Kubernetes (Helm)

```bash
helm install vektor deploy/helm/vektor \
  --namespace vektor --create-namespace \
  --set config.env=production \
  --set secrets.secretKey="$(openssl rand -hex 32)"
```

Production (managed datastores, external secrets):

```bash
helm install vektor deploy/helm/vektor -n vektor --create-namespace \
  --set postgresql.enabled=false --set redis.enabled=false \
  --set externalDatabaseUrl="postgresql+asyncpg://user:pass@pg:5432/vektor" \
  --set externalRedisUrl="redis://redis:6379/0" \
  --set ingress.enabled=true --set ingress.host=vektor.example.com
```

The chart deploys the API (readiness/liveness probes), a worker Deployment with an
HPA (CPU-based; swap for KEDA on Redis queue length), the UI, a ConfigMap, and a
Secret. Containers run as non-root (`uid 10001`).

## Configuration

See [`.env.example`](../.env.example). Validated at boot by `pydantic-settings`;
`Settings.guard_production()` refuses to start in production with the default secret
key or an external LLM backend that isn't explicitly allowed.

## Hardening checklist

- [ ] Set a strong `VEKTOR_SECRET_KEY` (32+ bytes). Never use the default.
- [ ] Source secrets from Vault / External Secrets Operator, not values.yaml.
      The dashboard references `vault.vektor.internal:8200` as the intended pattern.
- [ ] Run scan workers on an **isolated, authorized** network segment.
- [ ] Keep `VEKTOR_ALLOW_EXTERNAL_LLM=false` unless loot egress is explicitly approved.
- [ ] Put the API behind TLS + an authenticating ingress; restrict CORS origins.
- [ ] Enable Postgres encryption at rest; back up the audit table immutably.
- [ ] Set `VEKTOR_SCAN_RATE_LIMIT_PPS` to a value your targets' owners have approved.
- [ ] Review the append-only `audit_events` table in your SIEM (Splunk/Elastic integrations).

## Secrets management

Vektor expects to run with [HashiCorp Vault](https://www.vaultproject.io/) (or
equivalent). The Settings UI surfaces the Vault address and seal status; inject
`VEKTOR_SECRET_KEY`, `VEKTOR_ANTHROPIC_API_KEY`, and database credentials at runtime
rather than baking them into images or charts.

## Observability

The platform emits structured JSON logs (with secret redaction) via `structlog`.
Ship them to your stack; the dashboard references an OpenTelemetry → Grafana /
Tempo / Prometheus pattern. `/healthz` and `/readyz` back your probes.
