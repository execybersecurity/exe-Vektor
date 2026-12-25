# Raw Kubernetes manifests

The **supported** production path is the Helm chart in `../helm/vektor`, which
templates the API, worker pool (with HPA), UI, config, secrets, and ingress.

Render plain manifests from the chart if you prefer GitOps with static YAML:

```bash
kubectl apply -f namespace.yaml
helm template vektor ../helm/vektor \
  --namespace vektor \
  --set config.env=production \
  --set secrets.secretKey="$(openssl rand -hex 32)" \
  | kubectl apply -n vektor -f -
```

For production, disable the bundled datastores and point at managed services:

```bash
  --set postgresql.enabled=false --set redis.enabled=false \
  --set externalDatabaseUrl="postgresql+asyncpg://..." \
  --set externalRedisUrl="redis://..."
```
