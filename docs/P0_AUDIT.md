# P0 — Repository Audit

Date: 2026-12-21

## What was inspected

- The Muse workspace (`~/workspace`) — searched for any AMASA / APK /
  static-analyzer project.
- The connected Google Drive — searched for files named `AMASA`.

## Finding

**No existing AMASA repository was present** in either location, and no
JADX, Apktool or Androguard binaries were installed in this environment.
Python 3.12 was available; Flask/pytest were installed into a project
virtualenv with the project owner's permission.

## Decision (compatibility-preserving scaffold)

Because there was no codebase to preserve, AMASA was scaffolded fresh
exactly along the specified architecture, so the existing project can adopt
it incrementally:

- Project name unchanged: **Automated Mobile Application Security Analyzer
  (AMASA)**, Static Analyzer module.
- Backend remains **Flask** (not FastAPI), language **Python**, target
  platform Kali Linux.
- Engine identities remain **JADX, Apktool, Androguard**.
- The **dynamic analysis module was not created or modified**.
- No second repository: everything lives in this one `AMASA/` tree.
- Reporting consumes normalized result records, so existing engine output
  formats can be adapted in `amasa/engines.py` without changing reports.

## Compatibility risks / integration points

1. If the real repository has existing Flask routes, mount
   `amasa.web.create_app`'s blueprint-equivalent routes alongside them;
   route names here are namespaced under `/jobs`, `/catalog`, `/api`.
2. Existing result formats need a one-time mapping to `EngineResult`
   (job id, APK SHA-256, engine, rule id, status, evidence). Unknown or
   failed checks must map to NOT_EVALUATED / ENGINE_ERROR / INCONCLUSIVE,
   never NOT_FOUND.
3. If the real project already generates reports, keep them; the four PDFs
   here are additive (`report_jadx.pdf`, `report_apktool.pdf`,
   `report_androguard.pdf`, `report_correlation.pdf`).
4. MASVS sub-ids in catalog v1 should be verified against the MASVS
   version used in the FYP evaluation before making compliance claims.

## Files requiring modification in the real repo (expected)

- Static-analyzer result emission → emit `EngineResult` records.
- Flask app factory → register AMASA reporting routes.
- Report download view → serve the four generated PDFs with job isolation.
