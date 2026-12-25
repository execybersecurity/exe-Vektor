# The AI layer

Three independent, explainable models. Each has a trained path and a transparent
fallback so the platform never *requires* a GPU or a training run to function.

## 1. Triage classifier (`vektor.ai.triage`)

**Job:** score each finding's exploit probability (0–1) and priority (0–10), and
auto-resolve likely false positives.

**Features** (`vektor.ai.features`, all interpretable):
`cvss`, `severity_rank`, `poc_available`, `has_cve`, `internet_facing`,
`high_value_keyword`, `patch_available`.

**Model:** a gradient-boosted classifier (`scikit-learn`). If
`backend/vektor/ai/artifacts/triage.joblib` is present it is used; otherwise a
weighted-logit heuristic with the same feature weights stands in.

**Explanations:** every score ships per-feature contributions and the top-3 drivers
(a SHAP-style decomposition), surfaced in the Triage view.

**Train it:**

```bash
pip install -e ".[ml]"
vektor-train --samples 20000 --out backend/vektor/ai/artifacts/triage.joblib
```

The training script (`vektor.ai.train`) generates a labeled dataset, trains, prints
ROC-AUC + a classification report, and writes the artifact. Swap `generate_dataset`
for your real labeled corpus of historical findings to train on production data.

## 2. Attack-chain correlation (`vektor.ai.correlation`)

**Job:** link isolated findings into multi-step exploitation paths.

Rule-based pivot analysis scoped to a common root domain. The canonical chain:
perimeter RCE (SSL-VPN) → exposed datastore (Redis) → lateral RCE. Chain membership
raises a finding's severity floor to `high` and produces a human-readable narrative.
Extend `_PIVOT_RULES` to add pivots (e.g. SSRF → metadata endpoint → cloud creds).

## 3. Attack-surface forecast (`vektor.ai.forecast`)

**Job:** project a workspace risk score over a 30-day horizon and rank per-asset
exposure.

**Model:** an LSTM time-series model when `artifacts/forecast.pt` is present;
otherwise a damped-trend projection anchored on recent risk. Trending-CVE
weaponization ETAs come from the cached threat-intel feed
(`scripts/refresh_intel.py`), so the forecast works fully offline.

## 4. Report Narrator (`vektor.ai.narrator`)

**Job:** turn findings into Executive / Technical / Remediation / Compliance reports.

**Grounding contract:** the narrator computes every figure from the supplied
findings — it never invents counts, CVEs, or assets. The default backend is
**self-hosted** (deterministic template synthesis). Anthropic / OpenAI backends are
opt-in and only reachable when `VEKTOR_ALLOW_EXTERNAL_LLM=true`, because scan loot
may contain credentials and PII.

```bash
# Self-hosted (default) — no data leaves your infrastructure:
VEKTOR_NARRATOR_BACKEND=self_hosted

# External (opt-in, both required):
VEKTOR_ALLOW_EXTERNAL_LLM=true
VEKTOR_NARRATOR_BACKEND=anthropic
VEKTOR_ANTHROPIC_API_KEY=sk-ant-...
```

Every generated report ends with a human-review notice. Vektor narrates evidence;
it does not replace analyst judgement — consistent with the AAPT doctrine:
**"AI suggests. Humans approve. Systems evolve."**
