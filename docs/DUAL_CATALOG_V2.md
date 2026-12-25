# Dual-Analysis Catalog v2 (candidate layer)

Status: **proposed / candidate**. This document summarizes the v2 spec as
implemented on the AMASA (static) side. It does not replace anything that
already works.

## Relationship to the v1.1 catalog

- The approved catalog stays **v1.1**: 110 rules (`AMASA-<CAT>-NNN`),
  three static engines (JADX, Apktool, Androguard), existing detectors,
  Flask app, project name — all unchanged.
- v2 is a **candidate layer beside v1.1**: 110 rules `AM-001`..`AM-110`
  in `amasa/data/dual_catalog_v2.json`, loaded/validated by
  `amasa/dual_catalog.py` (`load_dual_catalog`, `get_dual_rule`,
  `rules_by_priority`, `rules_by_category`, `dual_catalog_metadata`).
  Validation enforces exactly 110 unique ids `AM-001`..`AM-110`.
- Each v2 rule carries: `id`, `title`, `cwe`, `priority` (P1/P2/P3),
  `capabilities`, `category`, `static_evidence` (what static analysis
  should look for), `dynamic_validation` (how a dynamic analyzer would
  confirm it at runtime), and `fp_guard_remediation` (false-positive
  guard + fix guidance).
- **Detectors are NOT all implemented.** A rule existing in v2 means the
  check is specified, not that AMASA or DynaHook detects it today.
  Do not claim v2 coverage in a demo/viva beyond what a test proves.
- **P1 is monitoring-first**: P1 rules are the first candidates for
  dynamic monitoring/validation, before P2, then P3.

## Catalog shape

Priorities: **P1 = 28, P2 = 72, P3 = 10** (total 110).

| Category | Rules |
|---|---:|
| Cryptography | 18 |
| Network and TLS | 10 |
| Storage and secrets | 18 |
| Components and IPC | 18 |
| WebView | 12 |
| Code and native security | 16 |
| Authentication and authorization | 14 |
| Configuration, privacy and dependencies | 4 |

## Correlation contract (`amasa/dual_correlation.py`)

`correlate(static_findings, dynamic_events)` takes plain dicts.
Static findings may use v1 ids (`AMASA-STORAGE-001`) or v2 ids
(`AM-001`); both are accepted as-is. **No v1↔v2 id mapping is invented** —
cross-catalog matching happens only via an explicit shared `root_cause`.

- Key: `rule_id + instance`, where instance is the explicit `instance`
  field or the joined `component`/`method`/`sink`/`asset` present.
- Dedupe: items sharing a `root_cause` merge into one finding, retaining
  all rule ids and tags.
- Classification: `runtime_validated` (static + dynamic agree),
  `dynamic_only` (runtime only), `static_only` (static only — not proof
  of safety; the code path may simply not have run).
- Exclusions: weak signals **alone** are `informational`, never scored:
  permission-only, API-usage-only, public identifier, JavaScript-enabled,
  reflection use, native-library presence, Firebase URL presence.
  If the other side corroborates the same key/root cause, the finding is
  scored normally (it is no longer "alone").

## Scoring audit

### AMASA Index (v2)

```
AMASA Index = round(70 * (CVSS / 10) + 30 * B, 1)
```

B = business criticality in [0, 1]. Example: CVSS 8.1, B 0.70 →
56.7 + 21.0 = **77.7**. If CVSS or B is unknown the index is `None`
(rendered N/A), never zero-filled.

Default B rubric (deterministic, documented in `amasa/risk.py`,
overridable per job or per rule via
`compute_risk(job, business_criticality=...)` — a float job-wide, or a
dict `rule_id -> float|None`; a job may also carry
`job.business_criticality`). Each finding records
`business_criticality` and `business_criticality_rationale`.

| Category | Base B | | Severity | Adjustment |
|---|---:|---|---|---:|
| AUTH | 0.85 | | CRITICAL | +0.10 |
| NETWORK | 0.80 | | HIGH | +0.05 |
| STORAGE | 0.75 | | MEDIUM | 0.00 |
| CRYPTO | 0.75 | | LOW | −0.10 |
| PRIVACY | 0.70 | | INFO | −0.20 |
| CODE | 0.70 | | | |
| PLATFORM | 0.65 | | | |
| RESILIENCE | 0.45 | | | |

B = clamp(base + adjustment, 0, 1). The job summary reports
`max_amasa_index` / `mean_amasa_index` (`None` when nothing is scored).
The dashboard Risk panel and the correlation PDF show the AMASA Index
alongside the composite; the risk API (`/api/jobs/<id>/risk`) exposes
all fields.

### Composite risk (existing, relabelled)

`composite_risk` is kept for backward compatibility and is labelled in
every output as an **internal experimental index, not
official/calibrated**. It blends the local CVSS/EPSS/LEV/DREAD/SSVC
estimates; it has not been calibrated against labelled outcomes.

### Official metrics are N/A without verified CVE data

AMASA has no CVE feed. Per finding, `epss_official`, `lev_official`
and `kev` are `None` (N/A) unless verified CVE input is supplied:
`compute_risk(job, cve_data={rule_id: {"cve_id": "CVE-YYYY-NNNN",
"verified": True, "epss_official": …, "lev_official": …, "kev": …}})`.
Unverified/malformed entries are ignored. The existing
`epss_estimate` / `lev_estimate` remain deterministic local estimates,
not official FIRST.org EPSS or NIST LEV values.

## Validation gates (before any rule is claimed working)

A v2 rule may only be promoted from candidate to "implemented" when:

1. A detector exists (static, dynamic, or both, per its capabilities).
2. **Positive and negative controls** exist: at least one known-vulnerable
   case it must flag (TP) and one known-safe look-alike it must not flag
   (TN), exercising the rule's `fp_guard_remediation`.
3. Results are reported as a confusion matrix — TP / FP / TN / FN — with
   **precision = TP/(TP+FP)** and **recall = TP/(TP+FN)**, denominators
   stated. Undefined metrics (zero denominator) are reported as
   undefined, never as 0 or 100%.
4. Cross-engine or static↔dynamic agreement alone is not ground truth
   and is never reported as accuracy.

Benchmark corpora for this evaluation (labelled, intentionally
vulnerable / safe pairs): **Ghera**, **DroidBench**, **CryptoAPI-Bench**,
and **OWASP MASTG** test cases. Until a rule has run against such a
corpus, its precision/recall are **pending**, not estimated.

## Honest limits

- v2 detectors: not all implemented; P1 monitoring-first is a plan, not
  coverage.
- CVSS scores feeding the AMASA Index are catalog-derived estimates
  (severity anchor + category), not analyst-scored CVSS vectors for a
  specific app; B defaults are a rubric, not measured business impact.
- Official EPSS/LEV/KEV: N/A without verified CVE data (see above).
- Correlation classifies agreement between two imperfect observers;
  `runtime_validated` means both sides reported the same
  rule+instance/root cause, not a proof of exploitability.
