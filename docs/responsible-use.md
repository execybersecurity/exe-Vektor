# Responsible use policy

Vektor AI is active offensive-security tooling. It performs reconnaissance, port
scanning, web-application testing, and vulnerability assessment against live
targets. **Operating it against systems you do not own or lack explicit written
authorization to test is illegal** in most jurisdictions (e.g. the US Computer Fraud
and Abuse Act, the UK Computer Misuse Act, South Africa's Cybercrimes Act 19 of 2020)
and violates this project's license terms.

## The operator's responsibilities

1. **Obtain written authorization** — a signed engagement contract, statement of
   work, or bug-bounty program scope — *before* adding any target.
2. **Record the authorization reference** on the workspace (`authorization_ref`).
3. **Define an accurate scope.** `scope_in` must contain only assets you are
   permitted to test; `scope_out` excludes carve-outs (e.g. third-party-hosted
   billing). The demo workspace excludes `billing.acme.com` as an example.
4. **Respect rate limits and testing windows** agreed with the asset owner
   (`VEKTOR_SCAN_RATE_LIMIT_PPS`, scan scheduling).
5. **Handle loot responsibly** — scan output may contain credentials and PII. Keep
   the narrator self-hosted unless egress is contractually approved.

## How Vektor enforces scope (defense in depth)

| Control | Where | Behavior |
| --- | --- | --- |
| Authorization attestation | API (`ScanCreate.authorized`) | A scan cannot be launched without `authorized: true`, recorded with the operator identity. |
| Scope allow-list | `ScopeGuard` (`core/scope.py`) | Targets not matching `scope_in` (or matching `scope_out`) are rejected with `422` before dispatch. |
| Discovered-asset re-check | `ScanEngine` | Every asset found mid-scan is re-evaluated; out-of-scope discoveries are logged and **not** followed. |
| Append-only audit log | `audit_events` | Launches, rejections, status changes, and report generation are recorded immutably. |
| Lookalike rejection | `ScopeGuard` | `acme.com.attacker.net` does **not** match `*.acme.com`. |

These controls reduce — but do not eliminate — the risk of misuse. **They are not a
substitute for the operator's legal authorization.**

## What this project will not accept

Per [`CONTRIBUTING.md`](../CONTRIBUTING.md) and [`SECURITY.md`](../SECURITY.md),
contributions whose primary purpose is to enable unauthorized access, to evade
authorization controls, or to weaponize the platform against non-consenting targets
will be rejected.

## Reporting misuse or vulnerabilities

Security issues in Vektor itself: **security@ex-cybersecurity.co.za** (see
[`SECURITY.md`](../SECURITY.md)). Do not open public issues for vulnerabilities.

---

> Doctrine (AAPT framework): **"AI suggests. Humans approve. Systems evolve."**
> Automation accelerates testing; it never removes the human authorization and
> judgement that make that testing lawful.
