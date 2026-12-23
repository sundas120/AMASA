# AMASA — Final Numbers & Readiness Sheet

Updated and re-verified on **Tuesday 22 December 2026** after the extra
1,000-test run and the live dashboard launch. This replaces the morning
version, which quoted the older 1,173-test count.

## Verified today

- Test suite: **2,378 passed** (`python -m pytest -q`, re-run just now)
  - Includes 1,200 newer cases: 800 APK-by-rule-category +
    400 APK-by-severity, on top of the earlier 1,173
- Dashboard `/`: **200 OK**
- Catalog `/catalog`: **200 OK**
- Health check `/healthz`: **ok — 110/110 detectors active**
  (94 presence detectors + 16 absence/missing-control detectors,
  0 rules without a detector)
- Project ZIP: **142 files**, stored on Google Drive (link below)
- Live hosted dashboard: **AMASA Live Dashboard** in Muse
  (Drive stores the ZIP but cannot run the Flask server)

## Numbers you can quote

- **110 rules** in the shared catalog (v1.1.0), every one active
- **100 synthetic labelled APKs**, 110 injected vulnerabilities
- **110/110 detected, 0 missed**
  - JADX 102/102 · Apktool 58/58 · Androguard 110/110 (applicable rules)
- Any-engine: precision **0.894**, recall **1.000**, F1 **0.944**
  (13 extra findings are overlapping cross-fire, counted honestly)
- **33,000 rule evaluations** underneath the dataset tests
  (100 APKs × 110 rules × 3 engines)
- **2,378 pytest tests**, all passing
- Demo job: health **83/100 (B+)**, Critical 1 · High 13 · Medium 4 · Low 2,
  97.8% coverage
- **4 PDFs**: `report_jadx.pdf`, `report_apktool.pdf`,
  `report_androguard.pdf`, `report_correlation.pdf`

## Say this caveat before an examiner asks

The 100 APKs and demo job are **synthetic fixtures**, not installable or
real-world apps. The results prove every detector fires on known
vulnerabilities — they are not a claim of real-world accuracy. Cross-engine
agreement is a triage signal, not proof of a verified vulnerability.

## Run it locally

```bash
cd AMASA
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
# open http://127.0.0.1:5000
```

Proof commands:

```bash
pip install -r requirements-dev.txt
python -m pytest -q                              # 2,378 tests
python scripts/generate_and_test_dataset.py      # regenerate + re-evaluate
python scripts/run_demo.py                       # regenerate the 4 PDFs
```

## Where it lives

Live dashboard: **AMASA Live Dashboard** (hosted in Muse — open it from
the chat card; it shows the labelled synthetic demo job, searchable
110-rule catalog, correlation matrix, findings triage, and dataset
evaluation).

Google Drive folder: **AMASA - Automated Mobile Application Security Analyzer**
https://drive.google.com/drive/folders/1QuVxsRlAvqn2X5DFvn0kXT7iGuKU9b14

Project ZIP:
https://drive.google.com/file/d/1B6bpFPXHaacxHos4psZT2US-1BtsPnSw/view?usp=drivesdk

Full demo script: `docs/DEMO_AND_VIVA_GUIDE.md` inside the project.
