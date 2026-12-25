# Security Policy

## Responsible & authorized use

Vektor AI is **active offensive-security tooling**. It performs reconnaissance, port scanning,
web-application testing, and vulnerability assessment against live targets. Using it against
systems you do not own or do not have **explicit, written authorization** to test is illegal in
most jurisdictions and is strictly against this project's terms.

Vektor enforces this at three layers, but **the operator remains legally responsible**:

1. **Scope allow-list** — every workspace defines an explicit set of in-scope hosts, CIDRs, and
   domains. The `ScopeGuard` rejects any scan target that does not match (`backend/vektor/core/scope.py`).
2. **Authorization attestation** — launching a scan requires an `authorized=true` attestation
   recorded with the operator identity and timestamp for audit.
3. **Audit log** — every scan, target, and operator action is written to an append-only audit
   trail that the application itself cannot disable.

See [`docs/responsible-use.md`](docs/responsible-use.md) for the full operator policy.

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | ✅ |
| < 1.0 | ❌ (pre-release) |

## Reporting a vulnerability

If you discover a security vulnerability **in Vektor AI itself**, please report it privately.

- **Email:** security@ex-cybersecurity.co.za
- **PGP:** available on request
- Please do **not** open a public issue for security vulnerabilities.

We aim to acknowledge reports within **72 hours** and to provide a remediation timeline within
**7 days**. We support coordinated disclosure and will credit reporters who wish to be named.

## Handling of scan data ("loot")

Scan results frequently contain sensitive data about target systems — credentials, tokens, and
PII. Vektor treats all scan output as sensitive:

- Loot is stored encrypted at rest (application-level envelope encryption; see `docs/deployment.md`).
- The Report Narrator is **self-hosted by default**. Sending loot to an external LLM API requires
  explicitly setting `VEKTOR_ALLOW_EXTERNAL_LLM=true` **and** enabling it per-workspace.
- Secrets are never logged; the logging pipeline runs a redaction filter
  (`backend/vektor/core/redaction.py`).
