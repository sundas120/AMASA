# Compare Builds example: allsafe v1.5 vs v1.6

Real two-version example generated locally on 2026-12-28 with
`analyze_apk` + `compare_jobs` (no demo job).

- v1: allsafe v1.5, SHA-256 1dafb60ee85b71d5f196cb756050e1129c776b028f3ac622c123afecb3fd47d5
- v2: allsafe v1.6, SHA-256 d6792d6634a033f048f935f1269179d3c27b859c4c34b1e9e5b008a88375efd9
- Package: infosecadventures.allsafe (both)
- Engines: Androguard slot completed both sides (11 findings each);
  JADX and Apktool were NOT_EVALUATED locally because those binaries
  (and Java) are not installed in this environment. Their rules are
  therefore "not comparable" in the diff, never counted as fixed/new.
- Result: verdict unchanged, 0 new / 0 fixed / 11 persistent
  correlation findings, adjusted risk 49.2 -> 49.2, health 68 -> 68.

Files: compare.json, report_compare.pdf.
