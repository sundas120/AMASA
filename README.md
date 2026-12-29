# AMASA — Automated Mobile Application Security Analyzer

**Static Analyzer module** · Flask + Python · JADX / Apktool / Androguard ·
dark security dashboard · shared 110-rule catalog · 3 engine PDF reports +
1 correlation PDF report.

> No trained dataset or ML model is required at runtime. There is no
> LVDAndro, CodeBERT, PyTorch, Transformers or GPU dependency. Catalog v1.1.0
> entries are manually authored (`provenance: manual`).

## System requirements (read this first)

AMASA runs three engines: JADX, Apktool and Androguard. Androguard is a
Python package, but **JADX and Apktool are system tools — they are NOT
installed by `pip install -r requirements.txt`** — and both need a
**64-bit Java 11 or later** runtime. Without them AMASA still starts and
Androguard still runs, but the JADX/Apktool engines report
**NOT EVALUATED** (never a fake "clean"), and AMASA shows a banner on the
home/dashboard pages naming the missing tool and the install route for
your OS. Full guide: [docs/INSTALL.md](docs/INSTALL.md).

| Requirement | Installed by |
|---|---|
| Python 3.10+, Flask, gunicorn, Androguard | `pip install -r requirements.txt` |
| JADX + Apktool + Java 11+ (64-bit) | system install below |

- **Kali / Debian / Ubuntu:** `sudo apt update && sudo apt install -y jadx apktool default-jre-headless`
  (or just run `./install.sh` on Kali — it does this for you).
- **macOS:** `brew install jadx apktool openjdk`
- **Windows (PowerShell): automatic, one command** from the AMASA folder:
  `powershell -ExecutionPolicy Bypass -File .\install.ps1`
  It installs Python dependencies (`.venv` + `requirements.txt`), Java 11+
  via winget when missing, and the latest official JADX zip + Apktool
  jar/`apktool.bat` into the repo-local `AMASA\tools` folder, adds them
  to your user PATH, and verifies `java`/`jadx`/`apktool` versions. No
  administrator rights needed. Already downloaded them yourself? Just drop
  them into `AMASA\tools` (`tools\jadx\bin\jadx.bat` or the extracted
  `tools\jadx-<version>\bin`, plus `tools\apktool\apktool.bat` +
  `apktool.jar`) — AMASA detects repo-local tools automatically before
  PATH, no PATH editing needed. See [tools/README.md](tools/README.md).
  Manual fallback: [docs/INSTALL.md](docs/INSTALL.md).

Verify in a new terminal: `java -version`, `jadx --version`,
`apktool --version`. Then restart AMASA and re-upload the APK so all three
engines run.

## Install on Kali Linux (like any other tool)

```bash
git clone https://github.com/sundas120/AMASA.git
cd AMASA
./install.sh
amasa
# then open http://127.0.0.1:5000
```

> If `./install.sh` says "Permission denied", run `chmod +x install.sh` first.

`install.sh` checks for Kali/Debian, apt-installs the dependencies
(`jadx apktool default-jre-headless python3-venv python3-pip git`),
creates `.venv`, pip-installs `requirements.txt`, and installs an `amasa`
launcher in `~/.local/bin` (it prints a PATH note if that directory is not
on your `PATH` yet). It is idempotent and non-destructive — re-running it
is safe. Custom bind address/port: `HOST=0.0.0.0 PORT=8080 amasa`.

Optional — run AMASA as a systemd user service (starts on login):

```bash
./install.sh --service        # installs amasa.service, enables + starts it
systemctl --user status amasa # dashboard: http://127.0.0.1:5000
```

Uninstall: `rm -f ~/.local/bin/amasa`, disable/remove the user service if
you installed it (`systemctl --user disable --now amasa`), and delete the
clone. Apt packages are left installed on purpose.

Manual alternative (any Linux):

```bash
cd AMASA
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
# open http://127.0.0.1:5000
```

**Scan a real APK:** drop, browse or paste your `.apk` in the dashboard
upload zone (**maximum 200 MB per APK**; larger uploads are rejected with a
clear HTTP 413 message, never a 500). The upload starts immediately with a
progress bar and speed (MB/s) below the zone; when it shows **Upload
successfully**, click **▶ Scan APK** below it and AMASA opens that APK's
dashboard with findings, correlation and the 4 PDF reports. Or from the
terminal: `python scripts/scan_apk.py /path/to/app.apk`.

**Extraction runs JADX + Apktool in parallel by default** on your PC
(built-in ZIP/DEX strings + Androguard metadata first, then both JVM
engines together, then rule scanning), so scans finish faster. Every APK
runs parallel locally regardless of its size. JVM heap caps and JADX
threads are sized from **available** RAM (not total), because other
processes on your PC are also using RAM. The budget is split across
all three engines — JADX 50% / Apktool 25% / Androguard 25% of
available-minus-reserve, each capped — about 768+384+384 MB when only
~1.9 GB is available on a busy 8 GB PC, 1728+832+832 MB with 4 GB
available, up to 5440+2688+2048 MB with 32 GB available. Androguard's
share becomes hard caps (DEX string count, text-asset bytes, metadata
subprocess timeout/memory limit).
If available RAM is low (<2.5 GB) the upload zone and dashboard warn
with the exact available MB and suggest closing heavy apps, while
parallel extraction still runs with the reduced heap. Override with
`AMASA_JADX_HEAP_MB` / `AMASA_APKTOOL_HEAP_MB`; if your PC
struggles, set `AMASA_EXTRACTION=sequential` to run one engine at a time
(`AMASA_EXTRACTION=parallel` forces parallel, `auto` is the default).
The live Railway deployment stays sequential automatically because its
container RAM is small. The dashboard and `/healthz` show the active mode.
For all three engines on a real APK install JADX + Apktool first
(Kali: `sudo apt install jadx apktool`); without them those engines report
NOT_EVALUATED (never a fake "clean") and the built-in DEX/manifest analysis
still runs.

The dashboard opens with a clearly-labelled **synthetic demo job** so every
screen, statistic and PDF works immediately without a real APK.

Generate the demo PDFs + catalog JSON from the command line:

```bash
python scripts/run_demo.py     # writes sample_output/*.pdf
python -m pytest -q            # after: pip install -r requirements-dev.txt
```

## What is implemented

| Phase | Deliverable |
|---|---|
| P0 | Repository audit — see `docs/P0_AUDIT.md` (no existing repo was found in the workspace or Drive, so this is a clean scaffold preserving the specified Flask/Python architecture; the dynamic-analysis module was not touched) |
| P1 | Shared, versioned, validated **110-rule catalog** (`amasa/catalog.py`, exported to `amasa/data/rules.json`) + normalized result schema with FOUND / NOT_FOUND / NOT_APPLICABLE / NOT_EVALUATED / ENGINE_ERROR / INCONCLUSIVE |
| P2 | Individual PDF reports: `report_jadx.pdf`, `report_apktool.pdf`, `report_androguard.pdf` (branding, APK hash/metadata, coverage, findings by severity/category, evidence, remediation, not-evaluated rules, limitations, secret redaction, page numbers) |
| P3 | `report_correlation.pdf`: 110-row matrix, AGREEMENT_3 / AGREEMENT_2 / SINGLE_ENGINE / NO_FINDING / INSUFFICIENT_DATA, evidence-level vs rule-level agreement, ambiguous matches, pairwise Jaccard + Cohen's kappa with documented denominators, undefined metrics as `undefined` (never 0) |
| P4 | Research gaps G1–G5 interfaces (`amasa/evaluation.py`); G2/G3/G4 metrics stay **pending** until independently labelled ground truth / matched variants are supplied — nothing is fabricated |
| P5 | Flask dashboard matching the reference design (sidebar, pipeline, health gauge, severity cards, trend, Evaluation Coverage panel, attack surface, triage table) + routes below |
| P6 | 8,350 pytest tests (synthetic fixtures), deterministic PDFs, synthetic demo, documentation |

## Routes

```
GET  /                                        dashboard (demo job, or ?job=<id>)
GET  /jobs/<id>                               job dashboard / status
GET  /jobs/<id>/engines                       engine summaries
GET  /jobs/<id>/correlation                   correlation matrix page
GET  /jobs/<id>/reports/report_jadx.pdf       (also apktool / androguard / correlation)
GET  /jobs/<id>/evaluation                    G1–G5 status
GET  /catalog                                 shared rule catalog
GET  /history                                 scan history (tick two jobs to compare)
GET  /compare                                 Compare Builds (pick two scans or upload two APKs)
POST /compare                                 run compare, redirect to result
GET  /compare/<compare_id>                    comparison result (correlation + per-engine tabs)
GET  /compare/<compare_id>/report_compare.pdf comparison PDF download
GET  /api/compare?old=<job_id>&new=<job_id>   comparison JSON
GET  /api/compare/<compare_id>                stored comparison JSON
GET  /cloud                                   Cloud Scan (GitHub Actions RAM, PC free)
POST /api/cloud/start                         dispatch cloud scan {apk_url, apk_name}
GET  /api/cloud/status/<run_id>               cloud scan status polling
POST /api/cloud/import/<run_id>               import cloud result into dashboard
GET  /api/jobs  /api/jobs/<id>  /api/catalog
GET  /api/jobs/<id>/engines|correlation|evaluation
POST /api/jobs                                import job JSON (token required; disabled without AMASA_API_TOKEN)
POST /api/jobs/demo                           (re)create demo job (token required)
GET  /healthz
```

## Compare Builds

Compare two scans of the same app (old build v1, new build v2) without
rescanning: open **⇄ Compare Builds** in the sidebar, pick two existing
scans (or tick two jobs in Scan History), or upload two APKs. The result
shows new / fixed / persistent findings per engine (JADX, Apktool,
Androguard) and at correlation level, agreement changes, adjusted
risk/health/AMASA Index deltas, and permission/component changes, with a
downloadable `report_compare.pdf`. A rule that was NOT_EVALUATED,
ENGINE_ERROR, NOT_APPLICABLE or INCONCLUSIVE on either side is
"not comparable" and is never counted as fixed or new. Verdict:
regressed / improved / mixed / unchanged (rule text is in the report).
Example: `sample_output/compare_example/` (allsafe v1.5 vs v1.6).

Set `AMASA_API_TOKEN` to require an `X-AMASA-Token` header for writes,
report downloads, scan history and the jobs API. Without a token the
job-import/demo routes are disabled (403) so nobody can post a fake scan
report, but APK upload stays public for demo use — set a token (and use
the API with the header) for a private deployment. Accuracy is measured
only on labelled data; see `docs/ACCURACY_EVALUATION.md`.

Update your local clone (issue 17): `git pull` then
`pip install -r requirements.txt` (Windows PowerShell) or `amasa update`
(Kali/Linux launcher). Job IDs are strictly validated and report filenames are
whitelisted, preventing path traversal / cross-job artifact access.

## Cloud Scan (GitHub RAM)

Bari APK local RAM par timeout ho jaye to **☁ Cloud Scan** sidebar se
scan GitHub Actions runner (4 CPU / 16 GB RAM, parallel extraction) par
bhejo — tumharay PC ki RAM istemal nahi hogi. APK ka direct HTTPS link
do (masalan GitHub Release asset), status page par poll hoga, result
(job + 4 PDFs) khud dashboard mein import ho jayega. Setup: fine-grained
GitHub token (Actions read/write) sirf `AMASA_GITHUB_TOKEN` environment
variable mein. **Privacy:** repo public hai, APK link aur log sab ko
nazar aayega — sirf test/open-source APK bhejo. Detail:
`docs/CLOUD_SCAN.md`.

## Using real engine output

1. Run JADX / Apktool on an APK (helpers in `amasa/engines.py:
   run_external_engine`), or export Androguard artifacts.
2. Normalize each artifact tree with `scan_artifact_tree(engine, path, ...)`
   — **all 110 rules have active detectors** (94 presence detectors for
   vulnerable patterns + 16 absence detectors for missing controls such
   as certificate pinning or root detection). A missing engine or
   artifact is **never** converted to `NOT_FOUND`.
3. Save the `Job` via `JobStore` or `POST /api/jobs`; the four PDFs are
   generated automatically. Original engine output is preserved in
   `job.raw_outputs`.

## Synthetic APK dataset (100 APKs, all 110 rules)

```bash
python scripts/generate_and_test_dataset.py   # regenerate + re-evaluate
```

`dataset/` contains **100 synthetic labelled APK fixtures** covering all
110 catalog rules (110 injected vulnerabilities), `labels.json` ground
truth, and `DATASET_EVALUATION.md`. Latest run: **110/110 injected
vulnerabilities detected (100% detection rate, 0 missed)** by every
applicable engine; any-engine precision 0.894 / recall 1.000 / F1 0.944,
where the 13 extra findings are overlapping cross-fire indicators counted
honestly. These are detector training/evaluation fixtures — not
installable apps and not real-world samples.

## Honesty rules built into the code

- Agreement between engines ≠ verified vulnerability.
- Same rule in unrelated locations = rule-level agreement with an
  **ambiguous** evidence match, not the same finding.
- No accuracy / precision / recall / false-positive rate without
  independently labelled ground truth.
- Undefined statistics are `null` / "undefined", never zero.
- Secrets in evidence excerpts are redacted in reports and API output.
- Synthetic demo data is labelled synthetic on every surface.

## Project layout

```
app.py                  Flask entry point
amasa/
  models.py             schemas, statuses, validation
  catalog.py            shared 110-rule catalog (single source of truth)
  data/rules.json       exported catalog
  engines.py            JADX/Apktool/Androguard adapters + detectors
  correlation.py        agreement classification + Jaccard/kappa
  reports.py            4 PDF reports    pdf.py  stdlib PDF writer
  evaluation.py         G1–G5 + future dataset import gate
  demo.py               deterministic synthetic fixtures
  storage.py            isolated filesystem job store
  web.py                Flask app + dashboard context
  templates/            dashboard / correlation / catalog pages
tests/test_amasa.py     pytest suite
scripts/run_demo.py     demo PDF generation
sample_output/          generated demo PDFs + statistics
docs/                   P0 audit, phase report, limitations & future work
```

See `docs/PHASES.md` for the per-phase completion report,
`docs/LIMITATIONS.md` for assumptions, limitations and the future
dataset-integration path, and `docs/DEMO_AND_VIVA_GUIDE.md` for a
5-minute demo script and likely examiner questions.

## Update

```bash
amasa update          # git pull --ff-only + reinstall deps
amasa update --check  # only check if a newer version exists
amasa --version
```

Safe: refuses if you have local changes (commit/stash first, or
`amasa update --force`). Restart AMASA after updating.
