# AMASA — 5-Minute Demo & Viva Guide

Prepared from the delivered AMASA project (Flask/Python, JADX + Apktool + Androguard, shared 110-rule catalog). The bundled demo job is synthetic and labelled as such — say that out loud before an examiner asks.

## Run it (Kali / any Linux)

```bash
cd AMASA
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
# open http://127.0.0.1:5000
```

Backup proof if the dashboard will not start: `python scripts/run_demo.py` regenerates the four PDFs in `sample_output/`, and `python -m pytest -q` (after `pip install -r requirements-dev.txt`) runs the 2,373-test suite.

## 5-minute demo script

1. **Problem (30s).** Three static engines each see a different slice of an APK — decompiled code (JADX), resources/manifest (Apktool), bytecode structure (Androguard) — but their outputs cannot be compared directly. AMASA gives them one shared language.
2. **Dashboard (60s).** Point at the pipeline, health gauge, severity cards, MASVS panel and triage table. Note the demo job is synthetic so every screen works without a real APK.
3. **Shared catalog (60s).** Open `/catalog`: exactly 110 manually reviewed rules, every one with an active detector, each with CWE, MASVS (where verified), severity, remediation, applicable engines and `provenance: manual`. One catalog, three engines — no inconsistent copies.
4. **Engine reports (60s).** Download `report_jadx.pdf`, `report_apktool.pdf`, `report_androguard.pdf`. Show findings by severity/category, evidence references, remediation, rules not evaluated with reasons, and redacted secrets.
5. **Correlation (90s).** Open the correlation page / `report_correlation.pdf`: one row per rule, one column per engine. In the synthetic demo: 3 rules AGREEMENT_3, 10 AGREEMENT_2, 90 NO_FINDING (rest single-engine). Show pairwise Jaccard and Cohen's kappa with their denominators.

## Answers examiners usually probe

- **"Does agreement mean it is a real vulnerability?"** No. Agreement means multiple engines reported the same rule; it is not ground-truth verification, and AMASA never claims accuracy/precision/recall without independently labelled data.
- **"Same rule, different locations?"** That is rule-level agreement with an *ambiguous* evidence match — not automatically the same finding. Evidence-level matching is kept separate.
- **"What if an engine fails or a detector does not exist?"** The status is ENGINE_ERROR / NOT_EVALUATED / NOT_APPLICABLE / INCONCLUSIVE — never silently converted to NOT_FOUND.
- **"Why no ML / CodeBERT / LVDAndro?"** Deliberate: the runtime needs no dataset, model or GPU. G2–G4 evaluation interfaces exist but stay honestly *pending* until labelled ground truth or matched obfuscation variants are supplied; model-generated rules can never auto-promote into the approved catalog.
- **"Why is a statistic 'undefined' instead of 0?"** When kappa/Jaccard cannot be calculated meaningfully (e.g. no comparable evaluations), returning 0 would be a fabricated result. Undefined stays undefined, with exclusions documented.
- **"How are job artifacts protected?"** Job IDs are strictly validated, report filenames are whitelisted (no path traversal / cross-job access), secrets in evidence are redacted, and `AMASA_API_TOKEN` can require an `X-AMASA-Token` header for writes and downloads.
- **Research gaps G1–G5:** G1 multi-engine evidence inventory and G5 explainability (rule, engine, evidence, remediation, limitations, provenance on every finding) are implemented; G2 decompiled-code, G3 obfuscation-resilience and G4 false-positive evaluation are frameworks awaiting labelled data.

## Honest limitations to state first

- No existing AMASA repo was found, so this is a clean scaffold in the specified architecture; the dynamic module was not touched.
- All 110 rules have active detectors: 94 presence detectors plus 16 missing-control (absence) detectors, each proven by a vulnerable/control fixture test.
- Demo numbers come from synthetic fixtures, not a real APK scan.

## Dataset proof point
`python scripts/generate_and_test_dataset.py` regenerates 100 synthetic
labelled APKs covering all 110 rules and re-runs the evaluation:
110/110 injected vulnerabilities detected, 0 missed (precision 0.894
because 13 overlapping cross-fire indicators are counted honestly).
Say clearly that these are synthetic fixtures, not real-world samples.
