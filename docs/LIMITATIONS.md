# Assumptions, Limitations and Future Work

## Assumptions
- No existing AMASA repository was available (see `P0_AUDIT.md`); this is a
  compatible scaffold, not a rewrite of working code.
- Catalog v1.1.0 (110 rules) is manually authored. MASVS sub-ids follow the
  commonly used MASVS v2 naming and must be verified against the exact
  MASVS version used in evaluation before compliance claims are made.
- Evidence-location matching normalises file/class basenames and ignores
  line numbers; it is a documented heuristic, and non-matching locations
  are reported as ambiguous rather than forced into agreement.

## Limitations (stated, not hidden)
- **Detectors:** `amasa/engines.py` ships an active detector for **every
  one of the 110 rules** over decompiled/smali/XML/native/build text
  artifacts: 94 presence detectors (vulnerable pattern observed) and 16
  absence detectors (security control not observed, reported as inferred
  evidence at lower confidence). Regex indicators can still false-positive
  or false-negative on real code, so findings require analyst
  verification; the test-suite proves each detector fires on its
  vulnerable fixture and clears on its control fixture.
- **No real APK scan was performed in the build environment** (JADX /
  Apktool / Androguard binaries and a sample APK were not present). The
  demo job and dashboard trend/component numbers are synthetic fixtures,
  labelled synthetic in the UI, PDFs and API. The 100-APK dataset in
  `dataset/` is likewise synthetic: APK-structured fixtures with text
  manifest/smali artifacts (as the engines decode them), built for
  detector training/evaluation — detection rates on it do not claim
  real-world accuracy.
- **Agreement ≠ verification.** Cross-engine agreement is a triage signal.
- **G2/G3/G4 metrics are pending** until independently labelled benchmark
  ground truth and matched obfuscated/unobfuscated variants are imported.
  Source-code labels are not assumed to transfer to compiled apps, and
  obfuscation is taken from benchmark labels, never inferred from names.
- **Auth:** job isolation + optional shared token are implemented; a
  multi-user deployment should sit behind real authentication/SSO.
- PDF generation uses a small stdlib writer (Helvetica, text tables) for
  zero-dependency determinism; a reportlab-based theme can replace
  `amasa/pdf.py` without changing report content logic.

## Future dataset integration (offline only)
1. Train/evaluate any model (e.g. LVDAndro/CodeBERT experiments) **outside**
   the runtime analyzer.
2. Submit candidate rules via `import_catalog_candidates(...)`; they enter
   a `pending_review` queue with `dataset_import_reviewed` provenance.
3. A human reviewer approves entries and bumps the catalog version in a
   separate, reviewable change. Nothing is auto-promoted, ever.
4. Benchmark labels plug into `benchmark_evaluation` /
   `false_positive_evaluation` to unlock accuracy, precision, recall, F1,
   confusion matrices and false-positive rates — computed only over rules
   present in both predictions and ground truth, with exclusions reported.


## Compare Builds limitations
- Compare is rule-level per engine; no code-level diff; not-comparable
  rules (NOT_EVALUATED / ENGINE_ERROR / NOT_APPLICABLE / INCONCLUSIVE
  on either side) are excluded from fixed/new counts.
- A "fixed" rule means the pattern no longer matched in the new build;
  it does not prove the underlying vulnerability was remediated.
