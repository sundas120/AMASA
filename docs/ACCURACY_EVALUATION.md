# Accuracy evaluation (honest, labelled data only)

AMASA does **not** claim real-world accuracy. What has been measured,
on labelled data, is:

## 1. Synthetic labelled dataset (100 APKs, 110 injected flaws)

Source: `dataset/dataset_evaluation.json` (regenerate with
`python scripts/generate_and_test_dataset.py`).

| Metric | Value |
|---|---|
| Injected / detected | 110 / 110 |
| TP / FP / FN / TN (APK x rule) | 110 / 13 / 0 / 10,877 |
| Precision | 0.894 |
| Recall | 1.000 |
| F1 | 0.944 |
| False-positive rate | 0.0012 |

This proves detectors fire on known fixtures. It is **not** real-world
accuracy: synthetic snippets match detector patterns by construction.

## 2. Ghera paired vulnerable/secure APKs (14 pairs, mapped rules)

Built-in DEX string engine only (JADX/Apktool NOT_EVALUATED locally):

- Before rule-quality tightening (2026-12-26): TP=4, FN=10, FP=4, TN=10
  (recall 0.286, precision 0.500, specificity 0.714).
- After tightening (2026-12-27 retest): TP=0, FN=14, FP=0, TN=14.
  Precision on mature apps improved (findings fell 30-47% across all
  retested sets), but the string engine no longer discriminates the
  lean Ghera pairs: vulnerable and secure variants contain the same API
  strings. Discriminating them needs data-flow analysis, which AMASA
  does not do. This is a known limitation, not a hidden one.

## 3. Real-app noise floor (no ground truth, so no accuracy claim)

998 official F-Droid APKs (Open1000) and 100-APK manual retest:
pattern findings on mature apps are indicators for analyst triage,
never confirmed vulnerabilities. Adjusted risk/health downweight
noise-floor rules; see `docs/RULE_QUALITY_AUDIT.md`.

## What would be needed for a real accuracy number

A labelled corpus of real apps with independently verified
vulnerabilities (per rule, per engine), scanned with all three engines
(JADX + Apktool + Androguard) on Kali/Railway, reporting TP/FP/TN/FN
with denominators. Until then: **accuracy = not measured on real apps.**
