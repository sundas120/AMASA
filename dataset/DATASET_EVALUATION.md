# AMASA Synthetic APK Dataset — Evaluation Report

Synthetic labelled fixtures (not installable apps, not real-world
samples). Every APK was scanned by all three engine adapters and
scored against its injected ground-truth labels.

- APKs generated and scanned: **100**
- Catalog rules covered: **110 / 110**
- Injected vulnerabilities: **110**
- Detected: **110** (1.000 detection rate)
- Missed: **0**

## Per-engine detection (applicable injected rules)

| Engine | Detected | Applicable | Rate |
|---|---:|---:|---:|
| jadx | 102 | 102 | 1.000 |
| apktool | 58 | 58 | 1.000 |
| androguard | 110 | 110 | 1.000 |

## Any-engine confusion metrics (per APK × rule)

- TP 110 · FP 13 · FN 0 · TN 10877
- Accuracy 0.999 · Precision 0.894 · Recall 1.000 · F1 0.944 · False-positive rate 0.001

False positives here are mostly cross-fire: one injected snippet
legitimately matching a second overlapping rule. They are counted
honestly rather than relabelled. Full per-APK detail is in
`dataset_evaluation.json`; labels are in `labels.json`.

## Detection by category

| Category | Detected | Injected |
|---|---:|---:|
| AUTH | 13 | 13 |
| CODE | 18 | 18 |
| CRYPTO | 15 | 15 |
| NETWORK | 16 | 16 |
| PLATFORM | 17 | 17 |
| PRIVACY | 8 | 8 |
| RESILIENCE | 8 | 8 |
| STORAGE | 15 | 15 |

## Most common cross-fire extra findings

- AMASA-RESILIENCE-007: 5 APK(s)
- AMASA-AUTH-005: 2 APK(s)
- AMASA-NETWORK-014: 1 APK(s)
- AMASA-NETWORK-008: 1 APK(s)
- AMASA-STORAGE-007: 1 APK(s)
- AMASA-CODE-017: 1 APK(s)
- AMASA-PRIVACY-003: 1 APK(s)
- AMASA-STORAGE-011: 1 APK(s)
