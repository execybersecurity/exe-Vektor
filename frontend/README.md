# Vektor AI — Web UI

A dependency-free single-page interface for the platform: Dashboard, Workspaces,
Scan Console, Threat Triage, Report Narrator, Attack Forecast, and Settings.

## Running

- **With the stack:** served by nginx on `:8080` (see `deploy/docker/Dockerfile.ui`),
  which proxies `/api` and `/ws` to the API service.
- **Standalone (demo):** open `index.html`, or
  `python -m http.server 8080 --directory frontend`. The UI ships with built-in
  demo data so it renders with no backend.

## Live mode

Include the API client and point it at your backend:

```html
<script src="static/api.js"></script>
<script>
  const api = new VektorAPI("http://localhost:8000");
  await api.login("operator@vektor.local", "vektor-demo");
  const findings = await api.listFindings("acme-corp-q2");
  // feed `findings` into the triage view…
</script>
```

`static/api.js` wraps every REST endpoint plus the live-console WebSocket
(`api.streamConsole(scanId, onLine)`). See `docs/api.md` for the full contract.

## Files

| File | Purpose |
| --- | --- |
| `index.html` | The SPA (markup, styles, view logic, demo data). |
| `static/api.js` | Browser API client for live mode. |
| `static/logo.svg` | Vektor mark. |
