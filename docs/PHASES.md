# Phase Completion Report (P0–P6)

All phases were completed automatically in one run, per the project
owner's instruction, instead of stopping after each phase.

## P0 — Repository audit
- Files created: `docs/P0_AUDIT.md`
- Summary: No existing AMASA repo found in workspace or Google Drive;
  scaffolded along the specified Flask/Python architecture. Dynamic
  module untouched.
- Tests: n/a (audit). Limitations: real-repo route/result-format mapping
  still to be done when that code is available.

## P1 — Catalog and result schemas
- Files created: `amasa/models.py`, `amasa/catalog.py`,
  `amasa/data/rules.json`, `amasa/redaction.py`
- Summary: One shared, versioned (1.0.0), validated catalog of exactly
  **110 manual rules** (STORAGE 15, CRYPTO 15, AUTH 13, NETWORK 16,
  PLATFORM 17, CODE 18, RESILIENCE 8, PRIVACY 8; catalog v1.1.0), each with CWE + MASVS
  mapping, severity, description, remediation, applicable engines,
  provenance and review status. Normalized `EngineResult` schema with the
  six required statuses; FOUND requires evidence; missing/failed engines
  can never become NOT_FOUND.
- Verify: `python -c "from amasa.catalog import catalog_metadata; print(catalog_metadata())"`

## P2 — Individual PDF reports
- Files created: `amasa/pdf.py` (stdlib-only deterministic PDF writer),
  `amasa/reports.py`
- Summary: `report_jadx.pdf`, `report_apktool.pdf`,
  `report_androguard.pdf` with branding, APK metadata/hash, engine
  version/duration, artifact coverage, executive summary, findings grouped
  by severity/category, evidence, remediation, not-evaluated rules,
  errors/limitations, secret redaction and page numbers.

## P3 — Correlation
- Files created: `amasa/correlation.py`
- Summary: 110-row matrix in `report_correlation.pdf`; AGREEMENT_3/2,
  SINGLE_ENGINE, NO_FINDING, INSUFFICIENT_DATA; rule-level vs
  evidence-level agreement with ambiguous matches recorded separately;
  pairwise Jaccard + Cohen's kappa over comparable completed evaluations
  only, with denominators/exclusions documented; undefined = null.
  No accuracy/precision/recall/FPR without ground truth.

## P4 — Research-gap evaluation (G1–G5)
- Files created: `amasa/evaluation.py`
- G1 evidence inventory: **implemented**. G5 explainability:
  **implemented**. G2 benchmark evaluation, G3 obfuscation resilience,
  G4 false-positive evaluation: interfaces **implemented**, metrics
  **pending** until labelled ground truth / matched variants are supplied.
- Future dataset gate: `import_catalog_candidates` validates candidates
  into a human review queue and promotes **zero** automatically. Runtime
  needs no LVDAndro/CodeBERT/PyTorch/Transformers/GPU/model.

## P5 — Flask integration + dashboard
- Files created: `app.py`, `amasa/web.py`, `amasa/storage.py`,
  `amasa/demo.py`, `amasa/engines.py`, `amasa/templates/*.html`
- Summary: Dark dashboard matching the reference image (sidebar, target
  card, pipeline, health gauge, severity cards, trend chart, MASVS panel,
  attack-surface donut + permission bars, correlation panel, triage
  table), driven by computed job data. Routes for job status, engine
  summaries, correlation matrix, four PDF downloads, catalog and
  evaluation (HTML + JSON API). Strict job-id validation, report
  whitelist, optional `AMASA_API_TOKEN`.

## P6 — Testing and documentation
- Files created: `tests/test_amasa.py`, `tests/conftest.py`,
  `scripts/run_demo.py`, `README.md`, `docs/LIMITATIONS.md`,
  `sample_output/` (4 demo PDFs + statistics)
- Tests executed: `python -m pytest -q` → **2,373 passed** (catalog
  validation, duplicate IDs, missing/failed/non-applicable/incomplete
  results, agreement + evidence matching, Jaccard, kappa, undefined
  statistics, PDF generation + determinism, redaction, Flask downloads,
  job isolation, G1–G5 pending/implemented states, import gate).
- Demo: `python scripts/run_demo.py` regenerates the synthetic demo PDFs
  reproducibly. Synthetic data is labelled as such everywhere.

## Remaining limitations
See `docs/LIMITATIONS.md`. In short: all 110 rules have active
presence/absence detectors (regex indicators, analyst verification still
required), no real APK was scanned
in this environment (no engine binaries / sample APK), and G2/G3/G4
metrics await labelled benchmark data.

## Dataset expansion (post-P6, owner-requested)
- Files created: `amasa/dataset.py`, `scripts/generate_and_test_dataset.py`,
  `dataset/` (100 synthetic APKs + `labels.json` +
  `DATASET_EVALUATION.md` + `dataset_evaluation.json`)
- Summary: 100 synthetic labelled APK fixtures covering all 110 rules
  (110 injected vulnerabilities), each scanned by all three engine
  adapters and scored against ground truth.
- Actual result: **110/110 detected, 0 missed**; per-engine detection
  JADX 102/102, Apktool 58/58, Androguard 110/110 (applicable rules);
  any-engine precision 0.894, recall 1.000, F1 0.944, FPR 0.0012
  (13 cross-fire extra findings from overlapping indicators).
- Verify: `python scripts/generate_and_test_dataset.py`

## 1,000+ test expansion (owner-requested)
- Files created: `tests/test_1000_cases.py` (1,150 parametrized cases:
  100 APK detection + 100 label/hash + 100 container structure +
  300 APK x engine scans + 110 rule coverage + 110 detector examples +
  330 rule x engine applicability)
- Actual result: **1,173 tests passed** in ~5s (1,150 new + 23 core).
  Underlying scan work: 100 APKs x 110 rules x 3 engines = 33,000 rule
  evaluations.
- Verify: `python -m pytest -q`

## Another 1,200 tests (owner-requested)
- Files created: `tests/test_more_1000_cases.py` (800 APK x category +
  400 APK x severity cases over the 100-APK dataset)
- Actual result: **2,373 tests passed** in ~7s.
- Verify: `python -m pytest -q`


## Compare Builds (owner-requested, 2026-12-28)
- Files: `amasa/compare.py` (pure diff: per-engine + correlation,
  verdict, risk/health delta, permissions/components, deterministic
  JSON/PDF), `ComparisonStore` in `amasa/storage.py`
  (`<store>/comparisons/<compare_id>/compare.json` +
  `report_compare.pdf`), routes in `amasa/web.py`
  (`/compare`, `/compare/<id>`, PDF, `/api/compare`),
  `templates/compare.html` + `compare_result.html`, sidebar link on
  every page, history compare checkboxes, `tests/test_compare.py`.
- Not-comparable rules (NOT_EVALUATED / ENGINE_ERROR /
  NOT_APPLICABLE / INCONCLUSIVE on either side) are never counted as
  new or fixed.
- Real example: allsafe v1.5 vs v1.6 in
  `sample_output/compare_example/` (local scan; JADX/Apktool were
  NOT_EVALUATED locally because the binaries are not installed in
  this environment, Androguard slot completed).
- Actual result: **8,350 tests passed** (`python -m pytest -q`).
