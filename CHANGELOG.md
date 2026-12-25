# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Planned
- Agentic recon planner that sequences tools from partial results
- Kubernetes operator for scan-worker autoscaling
- Multi-tenant RBAC with per-org isolation
- Continuous-engagement findings diff engine

## [1.0.0] - 2026-12-25

### Added
- FastAPI backend: auth (JWT), workspaces, scans, findings, reports, forecast APIs
- `ScopeGuard` scope allow-list + authorization attestation + append-only audit log
- Scanner orchestration engine with 9 scan-mode profiles and a pluggable adapter registry
- Tool adapters: nmap, amass, subfinder, httpx, nuclei, zap (with simulation fallbacks)
- Celery scan-worker pool with live WebSocket console streaming
- AI triage classifier (gradient boosting) with SHAP explanations and attack-chain correlation
- LSTM attack-surface forecast model with NVD/Exploit-DB trend features
- Retrieval-augmented Report Narrator (self-hosted default; Anthropic/OpenAI opt-in)
- Single-page web UI: dashboard, workspaces, console, triage, narrator, forecast, settings
- Docker Compose stack, Helm chart, raw k8s manifests
- GitHub Actions: CI, security scanning (Semgrep/Trivy/Gitleaks), release
- Full documentation set and seed data

[Unreleased]: https://github.com/exe-cybersecurity/vektor-ai/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/exe-cybersecurity/vektor-ai/releases/tag/v1.0.0
