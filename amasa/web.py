"""Flask integration (P5): dashboard + job/engine/correlation/report routes.

Existing public routes are preserved in spirit (this scaffold had none to
preserve — see docs/P0_AUDIT.md). Job IDs are strictly validated, report
downloads are whitelisted to the four generated PDFs, and an optional
AMASA_API_TOKEN protects writes/downloads when deployed.
"""
from __future__ import annotations

import json
import logging
import os
import re
import secrets
import tempfile
import time
from collections import Counter
from pathlib import Path

from flask import (Flask, abort, jsonify, redirect, render_template,
                   request, send_file, url_for)
from werkzeug.exceptions import HTTPException

from .apk_scan import (MAX_APK_BYTES, ApkTooLargeError, analyze_apk_file,
                       extraction_plan)
from .catalog import catalog_metadata, get_catalog
from .cloud_scan import (CloudScanError, cloud_configured, cloud_scan_status,
                         delete_temp_apk, github_repo, import_cloud_result,
                         start_cloud_scan, start_cloud_scan_upload)
from .compare import compare_jobs, validate_compare_id
from .correlation import correlate, correlation_statistics
from .demo import DEMO_COMPONENTS, DEMO_JOB_ID, DEMO_PERMISSIONS, DEMO_TREND, build_demo_job
from .engines import detector_coverage
from .evaluation import research_gap_summary
from .models import ENGINE_LABELS, ENGINES, Job, ResultStatus, SEVERITIES
from .redaction import redact, redact_obj
from .reports import REPORT_FILES
from .risk import compute_risk, health_score
from .storage import ComparisonStore, JobStore
from .system_requirements import check_system_tools

_DANGEROUS_PERMISSIONS = {
    "READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_CALL_LOG",
    "WRITE_CALL_LOG", "PROCESS_OUTGOING_CALLS", "BIND_ACCESSIBILITY_SERVICE",
    "REQUEST_INSTALL_PACKAGES", "SYSTEM_ALERT_WINDOW",
}
_HIGH_PERMISSIONS = {
    "ACCESS_FINE_LOCATION", "RECORD_AUDIO", "CAMERA", "READ_CONTACTS",
    "WRITE_CONTACTS", "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
    "READ_PHONE_STATE", "CALL_PHONE", "BODY_SENSORS", "QUERY_ALL_PACKAGES",
    "USE_BIOMETRIC", "USE_FINGERPRINT", "GET_ACCOUNTS", "READ_PROFILE",
    "ACCESS_COARSE_LOCATION", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO",
}


def _unlink_quietly(path) -> None:
    """Delete a temp file; a locked file must never fail a scan."""
    try:
        Path(path).unlink(missing_ok=True)
    except OSError:
        logging.warning("temp file left behind: %s", path)


_PERMISSION_RISK_ORDER = {"CRITICAL": 0, "HIGH": 1, "LOW": 2, "INFO": 3}
PERMISSIONS_TOP_N = 10


def _permission_risk(permission: str) -> dict:
    """Dashboard row for one real declared permission (display only)."""
    permission = str(permission).strip()
    name = permission.rsplit(".", 1)[-1]
    if name in _DANGEROUS_PERMISSIONS:
        risk, level = "CRITICAL", 95
    elif name in _HIGH_PERMISSIONS:
        risk, level = "HIGH", 75
    elif permission.startswith("android.permission."):
        risk, level = "LOW", 25
    else:  # app-defined permission
        risk, level = "INFO", 10
    return {"name": name, "full_name": permission,
            "risk": risk, "level": level}


def _permission_rows(raw_permissions) -> list[dict]:
    """Deduped, severity-sorted permission rows for the dashboard.

    A large app (GB WhatsApp, 2026-12-29) declares 100+ permissions and
    the same short name arrives from several packages (READ,
    READ_SETTINGS, ...), which made the card pages long with apparent
    duplicates. Dedupe by the displayed short name, keeping the highest
    risk row, then sort CRITICAL first so the top-N slice is the part
    an analyst actually needs.
    """
    by_name: dict[str, dict] = {}
    for item in raw_permissions or []:
        if isinstance(item, dict):  # demo rows are already shaped
            name = str(item.get("name") or "").strip()
            if not name:
                continue
            row = {"name": name,
                   "full_name": str(item.get("full_name") or name),
                   "risk": item.get("risk") or "INFO",
                   "level": item.get("level") or 10}
        else:
            if not str(item).strip():
                continue
            row = _permission_risk(str(item))
        existing = by_name.get(row["name"])
        if existing is None or (
                _PERMISSION_RISK_ORDER.get(row["risk"], 9)
                < _PERMISSION_RISK_ORDER.get(existing["risk"], 9)):
            by_name[row["name"]] = row
    return sorted(by_name.values(),
                  key=lambda r: (_PERMISSION_RISK_ORDER.get(r["risk"], 9),
                                 r["name"]))


def _engine_notices(job: Job, stats: dict) -> list[dict]:
    """Plain-language partial/timeout explanation per engine.

    "Apktool 11/58, 47 not eval." on its own reads like a broken tool.
    Say what happened: how many rules were evaluated, that
    NOT_EVALUATED means "could not check" (never "safe"), and why --
    timeout vs partial artifacts -- when the scan recorded it.
    """
    extraction = job.raw_outputs.get("extraction") or {}
    statuses = extraction.get("engine_status") or {}
    timeout_s = extraction.get("engine_timeout_seconds")
    notices = []
    for engine in ENGINES:
        v = stats["per_engine"][engine]
        status = str(statuses.get(engine) or "")
        cov = (job.artifact_coverage or {}).get(engine) or {}
        detail = ""
        raw = job.raw_outputs.get(engine)
        if isinstance(raw, dict):
            detail = str(raw.get("detail") or "")
        if cov.get("truncation_warning"):
            detail = str(cov["truncation_warning"])
        timed_out = (status == "timeout_partial" or cov.get("engine_timed_out")
                     or cov.get("timed_out"))
        partial = (timed_out or status == "completed_partial"
                   or v["not_evaluated"] > 0 or v["engine_error"] > 0)
        if not partial:
            continue
        label = ENGINE_LABELS[engine]
        done, total = v["evaluated_completed"], v["applicable_rules"]
        if done == 0:
            headline = f"{label} could not run — 0/{total} rules evaluated"
            reason = detail or "Engine unavailable on this machine."
        elif timed_out:
            headline = (f"{label} partial (timeout) — {done}/{total} "
                        "rules evaluated")
            limit = f" ({timeout_s}s limit)" if timeout_s else ""
            reason = (f"{label} did not finish extracting this APK "
                      f"within the time limit{limit}, so only the "
                      "artifacts produced so far were scanned. "
                      + (detail if detail and "timed out" not in detail.lower()
                         else ""))
        else:
            headline = f"{label} partial — {done}/{total} rules evaluated"
            reason = (detail or
                      f"{label} artifacts were incomplete for this APK, "
                      "so some rules had nothing to check against.")
        if v["not_evaluated"]:
            reason += (f" {v['not_evaluated']} rule(s) are "
                       "NOT_EVALUATED: they could not be checked — "
                       "that is not NOT_FOUND and does not mean safe.")
        if v["engine_error"]:
            reason += f" {v['engine_error']} rule(s) hit an engine error."
        notices.append({"engine": engine, "label": label,
                        "status": status or ("timeout_partial" if timed_out
                                             else "partial"),
                        "headline": headline, "reason": reason.strip(),
                        "evaluated_completed": done,
                        "applicable_rules": total,
                        "not_evaluated": v["not_evaluated"]})
    return notices


_SEVERITY_WEIGHT = {"CRITICAL": 8, "HIGH": 4, "MEDIUM": 2, "LOW": 1, "INFO": 0}
_SEVERITY_ORDER = {s: i for i, s in enumerate(SEVERITIES)}


def dashboard_context(job: Job) -> dict:
    catalog = {r.rule_id: r for r in get_catalog()}
    rows = correlate(job)
    stats = correlation_statistics(job, rows)
    found_rows = [r for r in rows
                  if any(s == ResultStatus.FOUND for s in r.statuses.values())]
    severity_counts = Counter(r.rule.severity for r in found_rows)
    penalty = sum(_SEVERITY_WEIGHT[r.rule.severity] for r in found_rows)
    health = health_score(penalty)
    grade = ("A" if health >= 90 else "B+" if health >= 80 else "B" if health >= 70
              else "C" if health >= 55 else "D")

    applicable = sum(v["applicable_rules"] for v in stats["per_engine"].values())
    completed = sum(v["evaluated_completed"] for v in stats["per_engine"].values())
    # Issue 10: this number is evaluation coverage (how many applicable
    # rules were actually evaluated), NOT MASVS compliance.
    evaluation_coverage = round(100 * completed / applicable, 1) if applicable else 0.0

    categories: dict[str, dict] = {}
    for row in rows:
        cat = categories.setdefault(row.rule.category, {"total": 0, "clean": 0})
        cat["total"] += 1
        if row.classification.value == "NO_FINDING":
            cat["clean"] += 1
    masvs = [{"name": f"MASVS-{cat}",
              "pct": round(100 * v["clean"] / v["total"]) if v["total"] else 0}
             for cat, v in sorted(categories.items())]

    findings = []
    for row in sorted(found_rows, key=lambda r: (_SEVERITY_ORDER[r.rule.severity],
                                                  r.rule.rule_id))[:12]:
        engines_found = [ENGINE_LABELS[e] for e in ENGINES
                         if row.statuses[e] == ResultStatus.FOUND]
        location = next((refs[0] for refs in row.evidence_refs.values() if refs), "-")
        findings.append({
            "rule_id": row.rule.rule_id, "title": row.rule.title,
            "engines": "+".join(engines_found), "severity": row.rule.severity,
            "location": location, "masvs": row.rule.masvs or "-",
            "status": row.classification.value.replace("_", " "),
        })

    trend = DEMO_TREND if job.synthetic else []
    trend_points = ""
    if trend:
        max_v = max(t["findings"] for t in trend)
        trend_points = " ".join(
            f"{20 + i * 52},{150 - int(125 * t['findings'] / max_v)}"
            for i, t in enumerate(trend))

    # Component/permission panels must describe THIS job. Demo numbers
    # belong only to the synthetic demo job; showing them on a real scan
    # (24 activities, READ_SMS, ...) invents attack surface the app may
    # not have. Real values come from the parsed binary manifest stored
    # at scan time; older jobs without them show an honest empty state.
    if job.synthetic:
        components: dict | None = DEMO_COMPONENTS
        raw_permissions = DEMO_PERMISSIONS
    else:
        raw_components = job.raw_outputs.get("components")
        components = raw_components if isinstance(raw_components, dict) \
            and raw_components else None
        raw_permissions = job.raw_outputs.get("permissions") or []
    permissions = _permission_rows(raw_permissions)
    permission_counts = Counter(p["risk"] for p in permissions)
    permission_summary = {
        "total": len(permissions),
        "declared": len(raw_permissions or []),
        "duplicates_removed": max(0, len(raw_permissions or [])
                                  - len(permissions)),
        "critical": permission_counts.get("CRITICAL", 0),
        "high": permission_counts.get("HIGH", 0),
        "low": permission_counts.get("LOW", 0),
        "info": permission_counts.get("INFO", 0),
        "showing": min(PERMISSIONS_TOP_N, len(permissions)),
    }
    donut_source = components or {}
    total_components = sum(donut_source.values()) or 1
    donut_parts, acc, colors = [], 0.0, ["#33566e", "#7fa3a1", "#b7c3cf", "#4a5a6a"]
    for (name, count), color in zip(donut_source.items(), colors):
        pct = 100 * count / total_components
        donut_parts.append(f"{color} {acc:.1f}% {acc + pct:.1f}%")
        acc += pct

    risk = job.raw_outputs.get("risk_engine") or compute_risk(job)
    # Headline health is the adjusted (triage) number; raw pattern health
    # stays visible so nothing is hidden. Older stored jobs without the
    # adjusted fields fall back to the raw number.
    adjusted_health = risk.get("adjusted_health", health)
    adjusted_grade = ("A" if adjusted_health >= 90 else
                      "B+" if adjusted_health >= 80 else
                      "B" if adjusted_health >= 70 else
                      "C" if adjusted_health >= 55 else "D")
    return {
        "job": job, "stats": stats, "health": adjusted_health,
        "extraction": job.raw_outputs.get("extraction") or extraction_plan(),
        "grade": adjusted_grade, "raw_pattern_health": health,
        "severity_counts": {s: severity_counts.get(s, 0) for s in SEVERITIES},
        "total_findings": len(found_rows),
        "evaluation_coverage": evaluation_coverage,
        "compliance": evaluation_coverage,  # legacy alias, label is coverage
        "truncation_warnings": [
            f"{ENGINE_LABELS.get(e, e)}: {c['truncation_warning']}"
            for e, c in (job.artifact_coverage or {}).items()
            if isinstance(c, dict) and c.get("truncation_warning")],
        "masvs": masvs, "findings": findings, "trend": trend,
        "trend_points": trend_points, "components": components,
        "permissions": permissions,
        "permissions_top": permissions[:PERMISSIONS_TOP_N],
        "permissions_rest": permissions[PERMISSIONS_TOP_N:],
        "permission_summary": permission_summary,
        "engine_notices": _engine_notices(job, stats),
        "donut_gradient": ", ".join(donut_parts),
        "catalog_total": len(catalog),
        "report_files": REPORT_FILES,
        "risk": risk,
    }


def create_app(store_root: str | Path | None = None, seed_demo: bool = True) -> Flask:
    app = Flask(__name__)
    # Two-APK compare upload needs room for both files (200 MB each)
    # plus multipart overhead; each file is capped while streaming.
    app.config["MAX_CONTENT_LENGTH"] = 2 * MAX_APK_BYTES + 2 * 1024 * 1024
    root = Path(store_root or os.environ.get(
        "AMASA_DATA_DIR", Path(__file__).resolve().parent.parent / "data" / "jobs"))
    store = JobStore(root)
    compare_store = ComparisonStore(root)
    app.config["AMASA_STORE"] = store
    app.config["AMASA_COMPARE_STORE"] = compare_store
    if seed_demo and not store.exists(DEMO_JOB_ID):
        store.save(build_demo_job())

    @app.context_processor
    def inject_system_tools():
        # Home/dashboard banner: if JADX/Apktool/Java are missing on this
        # machine, say so with the exact install route for the OS instead
        # of leaving the user to guess what NOT EVALUATED means.
        return {"system_tools": check_system_tools()}

    def require_token() -> None:
        """When AMASA_API_TOKEN is set, writes/downloads/history need it
        (header X-AMASA-Token, or ?token= for browser history)."""
        token = os.environ.get("AMASA_API_TOKEN")
        if token and token not in (request.headers.get("X-AMASA-Token"),
                                   request.args.get("token")):
            abort(401, description="Missing or invalid X-AMASA-Token")

    def require_token_strict() -> None:
        """Import/demo routes are DISABLED unless a token is configured
        (issues 2/3): without this, anyone could POST a fake scan
        report to the live site or poison the home page."""
        token = os.environ.get("AMASA_API_TOKEN")
        if not token:
            abort(403, description=(
                "Job import is disabled on this deployment "
                "(set AMASA_API_TOKEN to enable it). "
                "Upload a real APK instead."))
        if request.headers.get("X-AMASA-Token") != token:
            abort(401, description="Missing or invalid X-AMASA-Token")

    @app.after_request
    def security_headers(response):
        # Issue 15: baseline security headers on every response.
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; "
            "script-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    def load_or_404(job_id: str) -> Job:
        try:
            return store.load(job_id)
        except (FileNotFoundError, ValueError):
            abort(404, description=f"No such job: {job_id}")

    @app.get("/healthz")
    def healthz():
        tools = check_system_tools()
        plan = extraction_plan()
        return jsonify(status="ok", catalog_rules=catalog_metadata()["total_rules"],
                       max_upload_mb=MAX_APK_BYTES // (1024 * 1024),
                       extraction=plan["mode"],
                       extraction_detail=plan,
                       detectors=detector_coverage(),
                       system_tools={
                           "os": tools["os_label"],
                           "all_present": tools["all_present"],
                           "missing": tools["missing"],
                           "present": [t["name"] for t in tools["tools"]
                                       if t["found"]]})

    @app.get("/")
    def dashboard():
        requested = request.args.get("job")
        if requested:
            job = load_or_404(requested)
            return render_template("dashboard.html", **dashboard_context(job))
        real = [j for j in store.list_jobs() if j != DEMO_JOB_ID]
        # A corrupt/poisoned stored job must never 500 the home page
        # (issue 2): try newest first, skip anything unloadable.
        real.sort(key=lambda j: (store.root / j / "job.json").stat().st_mtime,
                  reverse=True)
        for job_id in real:
            try:
                return render_template(
                    "dashboard.html",
                    **dashboard_context(store.load(job_id)))
            except Exception:
                continue
        return render_template("empty.html")

    @app.get("/jobs/<job_id>")
    def job_status(job_id: str):
        job = load_or_404(job_id)
        return render_template("dashboard.html", **dashboard_context(job))

    @app.get("/api/jobs")
    def api_jobs():
        require_token()  # issue 13: gated when a token is configured
        return jsonify(jobs=store.list_jobs())

    @app.get("/api/jobs/<job_id>")
    def api_job(job_id: str):
        require_token()
        job = load_or_404(job_id)
        data = job.to_dict()
        data["statistics"] = correlation_statistics(job)
        return jsonify(redact_obj(data))  # issue 4: never leak secrets

    @app.get("/api/jobs/<job_id>/risk")
    def api_job_risk(job_id: str):
        require_token()
        job = load_or_404(job_id)
        return jsonify(redact_obj(
            job.raw_outputs.get("risk_engine") or compute_risk(job)))

    @app.post("/api/jobs/demo")
    def api_create_demo():
        require_token_strict()
        job = build_demo_job()
        store.save(job)
        return jsonify(job_id=job.job_id, synthetic=True), 201

    # --- Staged upload flow -------------------------------------------------
    # Selecting/dropping/pasting an APK uploads it first (browser shows
    # progress + speed). Scanning starts only when the user then clicks
    # Scan, which consumes the staged upload id. Staged files expire
    # after an hour and are cleaned up opportunistically.
    _STAGED_ID_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
    _STAGED_TTL_SECONDS = 3600
    staged_dir = root / "_staged_uploads"

    def _cleanup_staged() -> None:
        try:
            entries = list(staged_dir.iterdir())
        except OSError:
            return
        cutoff = time.time() - _STAGED_TTL_SECONDS
        for entry in entries:
            try:
                if entry.is_file() and entry.stat().st_mtime < cutoff:
                    _unlink_quietly(entry)
            except OSError:
                continue

    def _receive_upload(field: str, dest_dir: Path,
                        dest_name: str | None = None,
                        check_content_length: bool = True):
        """Stream one uploaded APK to disk, enforcing the 200 MB cap.

        Returns (path, total_bytes, original_filename). Never holds the
        whole APK in RAM; oversize/empty/wrong-type are clean aborts.
        """
        if check_content_length and request.content_length and \
                request.content_length > MAX_APK_BYTES + 2 * 1024 * 1024:
            abort(413, description=(
                "APK is larger than the 200 MB upload limit. "
                "Upload an APK of 200 MB or smaller."))
        upload = request.files.get(field)
        if upload is None or not upload.filename:
            abort(400, description="Choose an .apk file to upload")
        if not upload.filename.lower().endswith(".apk"):
            abort(400, description="File must end with .apk")
        dest_dir.mkdir(parents=True, exist_ok=True)
        if dest_name:
            tmp_path = dest_dir / dest_name
            handle = open(tmp_path, "wb")
        else:
            handle = tempfile.NamedTemporaryFile(
                suffix=".apk", delete=False, dir=dest_dir)
            tmp_path = Path(handle.name)
        total = 0
        try:
            with handle:
                while True:
                    chunk = upload.stream.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_APK_BYTES:
                        abort(413, description=(
                            "APK is larger than the 200 MB upload limit. "
                            "Upload an APK of 200 MB or smaller."))
                    handle.write(chunk)
            if total == 0:
                abort(400, description="Empty file uploaded")
        except BaseException:
            _unlink_quietly(tmp_path)
            raise
        return tmp_path, total, upload.filename

    def _scan_apk_path(tmp_path: Path, filename: str):
        saved = []
        def _save_before_cleanup(job):
            store.save(job)  # also generates the 4 PDF reports
            saved.append(job.job_id)
        try:
            job = analyze_apk_file(
                tmp_path, filename, work_dir_parent=root / "_scan_tmp",
                on_job_ready=_save_before_cleanup)
            if not saved:
                store.save(job)
            return job
        except HTTPException:
            raise
        except ApkTooLargeError as exc:
            abort(413, description=str(exc))
        except MemoryError:
            logging.exception("APK scan ran out of memory")
            abort(413, description=(
                "This APK is too large or complex for the memory "
                "available on this machine (200 MB upload limit). "
                "Try a smaller APK, close other apps, or use the "
                "live website / Kali with more RAM."))
        except ValueError as exc:
            abort(400, description=str(exc))
        except OSError as exc:
            logging.exception("APK scan file error")
            abort(400, description=f"APK could not be read or saved: {exc}")
        except Exception as exc:  # corrupt APKs must never surface as 500
            logging.exception("APK scan failed")
            abort(400, description=(
                f"Scan failed for this APK ({type(exc).__name__}: {exc}). "
                "Check the file is a complete, valid .apk and try again."))

    def _scan_uploaded_apk(field: str = "apk"):
        require_token()
        tmp_path = None
        try:
            tmp_path, _total, filename = _receive_upload(
                field, root / "_upload_tmp",
                check_content_length=(field == "apk"))
            return _scan_apk_path(tmp_path, filename)
        finally:
            if tmp_path is not None:
                _unlink_quietly(tmp_path)

    def _staged_paths(upload_id: str) -> tuple[Path, Path]:
        if not _STAGED_ID_RE.match(upload_id or ""):
            abort(404, description="Upload not found or expired. "
                                   "Please upload the APK again.")
        return (staged_dir / f"{upload_id}.apk",
                staged_dir / f"{upload_id}.json")

    def _load_staged(upload_id: str) -> tuple[Path, dict]:
        apk_path, meta_path = _staged_paths(upload_id)
        _cleanup_staged()
        if not apk_path.is_file() or not meta_path.is_file():
            abort(404, description="Upload not found or expired. "
                                   "Please upload the APK again.")
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            abort(404, description="Upload not found or expired. "
                                   "Please upload the APK again.")
        if time.time() - float(meta.get("created_at", 0)) > _STAGED_TTL_SECONDS:
            _delete_staged(upload_id)
            abort(404, description="Upload expired. "
                                   "Please upload the APK again.")
        return apk_path, meta

    def _delete_staged(upload_id: str) -> None:
        for path in _staged_paths(upload_id):
            _unlink_quietly(path)

    def _scan_staged(upload_id: str):
        apk_path, meta = _load_staged(upload_id)
        return _scan_apk_path(apk_path, meta.get("filename") or "app.apk")

    @app.post("/api/uploads/stage")
    def api_stage_upload():
        """Stage an uploaded APK without scanning it yet."""
        require_token()
        _cleanup_staged()
        upload_id = secrets.token_urlsafe(24)
        apk_path, total, filename = _receive_upload(
            "apk", staged_dir, dest_name=f"{upload_id}.apk")
        meta = {"filename": Path(filename).name, "size": total,
                "created_at": time.time()}
        try:
            (staged_dir / f"{upload_id}.json").write_text(
                json.dumps(meta), encoding="utf-8")
        except OSError as exc:
            _unlink_quietly(apk_path)
            abort(400, description=f"Upload could not be saved: {exc}")
        return jsonify(upload_id=upload_id, apk_name=meta["filename"],
                       size=total, status="uploaded",
                       message="Upload successfully"), 201

    @app.post("/api/uploads/<upload_id>/scan")
    def api_scan_staged(upload_id: str):
        """Scan a previously staged upload (user clicked Scan)."""
        require_token()
        job = _scan_staged(upload_id)
        _delete_staged(upload_id)
        found = sum(1 for r in job.results
                    if r.status == ResultStatus.FOUND)
        return jsonify(job_id=job.job_id, apk_name=job.apk_name,
                       package=job.package, synthetic=False,
                       engine_versions=job.engine_versions,
                       found_results=found,
                       dashboard=f"/jobs/{job.job_id}",
                       reports=list(REPORT_FILES.values())), 201

    @app.post("/api/compare/staged")
    def api_compare_staged():
        """Scan two staged uploads (old/new) and compare them."""
        require_token()
        payload = request.get_json(silent=True) or {}
        old_id = str(payload.get("old_upload_id") or "")
        new_id = str(payload.get("new_upload_id") or "")
        if not old_id or not new_id:
            abort(400, description="Upload both APKs before comparing")
        if old_id == new_id:
            abort(400, description="Upload the two builds separately")
        # Validate both before scanning either, so an expired second
        # upload does not waste a scan of the first.
        _load_staged(old_id)
        _load_staged(new_id)
        old_job = _scan_staged(old_id)
        new_job = _scan_staged(new_id)
        comparison = compare_jobs(old_job, new_job)
        compare_store.save(comparison)
        _delete_staged(old_id)
        _delete_staged(new_id)
        return jsonify(compare_id=comparison.compare_id,
                       compare_url=f"/compare/{comparison.compare_id}",
                       verdict=comparison.data.get("verdict")), 201

    @app.post("/upload")
    def upload_apk():
        """Browser upload: scan a real APK, then open its dashboard."""
        job = _scan_uploaded_apk()
        return redirect(url_for("job_status", job_id=job.job_id))

    @app.post("/api/jobs/upload")
    def api_upload_apk():
        job = _scan_uploaded_apk()
        found = sum(1 for r in job.results
                    if r.status == ResultStatus.FOUND)
        return jsonify(job_id=job.job_id, apk_name=job.apk_name,
                       package=job.package, synthetic=False,
                       engine_versions=job.engine_versions,
                       found_results=found,
                       dashboard=f"/jobs/{job.job_id}",
                       reports=list(REPORT_FILES.values())), 201

    @app.post("/api/jobs")
    def api_import_job():
        """Import normalized engine results (existing analyzer integration).

        Disabled unless AMASA_API_TOKEN is configured (issue 3)."""
        require_token_strict()
        payload = request.get_json(force=True, silent=True)
        if not payload:
            abort(400, description="JSON job payload required")
        try:
            job = Job.from_dict(payload)
        except Exception as exc:
            abort(400, description=f"Invalid job payload: {exc}")
        store.save(job)
        return jsonify(job_id=job.job_id,
                       reports=list(REPORT_FILES.values())), 201

    @app.get("/history")
    def scan_history():
        require_token()  # issue 13: gated when a token is configured
        jobs = []
        for job_id in store.list_jobs():
            try:
                job = store.load(job_id)
            except (FileNotFoundError, ValueError):
                continue
            jobs.append({
                "job_id": job.job_id, "apk_name": job.apk_name,
                "package": job.package, "created_at": job.created_at,
                "status": job.status, "synthetic": job.synthetic,
                "findings": len({r.rule_id for r in job.results
                                  if r.status == ResultStatus.FOUND}),
                "_mtime": (store.root / job_id / "job.json").stat().st_mtime,
            })
        jobs.sort(key=lambda j: j.pop("_mtime"), reverse=True)
        return render_template("history.html", jobs=jobs)

    @app.get("/jobs/<job_id>/engines")
    def engine_summaries(job_id: str):
        job = load_or_404(job_id)
        stats = correlation_statistics(job)
        engines = []
        for name in ENGINES:
            v = dict(stats["per_engine"][name])
            applicable = v["applicable_rules"]
            v["name"] = name
            v["label"] = ENGINE_LABELS[name]
            v["version"] = job.engine_versions.get(name, "version not recorded")
            v["coverage"] = (round(100 * v["evaluated_completed"] / applicable)
                             if applicable else 0)
            engines.append(v)
        return render_template("engines.html", job=job, engines=engines)

    @app.get("/api/jobs/<job_id>/engines")
    def api_engine_summaries(job_id: str):
        require_token()
        job = load_or_404(job_id)
        return jsonify(redact_obj(correlation_statistics(job)["per_engine"]))

    @app.get("/jobs/<job_id>/correlation")
    def correlation_page(job_id: str):
        job = load_or_404(job_id)
        rows = [r.to_dict() for r in correlate(job)]
        return render_template("correlation.html", job=job, rows=rows,
                               stats=correlation_statistics(job))

    @app.get("/api/jobs/<job_id>/correlation")
    def api_correlation(job_id: str):
        job = load_or_404(job_id)
        require_token()
        return jsonify(redact_obj(dict(
            rows=[r.to_dict() for r in correlate(job)],
            statistics=correlation_statistics(job))))

    @app.get("/jobs/<job_id>/reports/<report_name>")
    def download_report(job_id: str, report_name: str):
        require_token()
        if report_name not in REPORT_FILES.values():
            abort(404, description="Unknown report")
        load_or_404(job_id)
        path = store.report_path(job_id, report_name)
        return send_file(path, as_attachment=True, download_name=report_name,
                         mimetype="application/pdf")


    def _job_choices() -> list[dict]:
        choices = []
        for job_id in store.list_jobs():
            try:
                job = store.load(job_id)
            except (FileNotFoundError, ValueError):
                continue
            choices.append({
                "job_id": job.job_id, "apk_name": job.apk_name,
                "package": job.package, "created_at": job.created_at,
                "synthetic": job.synthetic,
                "_mtime": (store.root / job_id / "job.json").stat().st_mtime,
            })
        choices.sort(key=lambda j: j.pop("_mtime"), reverse=True)
        return choices

    def _run_compare(old_id: str, new_id: str):
        if old_id == new_id:
            abort(400, description="Choose two different scans to compare")
        old_job = load_or_404(old_id)
        new_job = load_or_404(new_id)
        comparison = compare_jobs(old_job, new_job)
        compare_store.save(comparison)
        return comparison

    @app.get("/compare")
    def compare_page():
        require_token()
        return render_template("compare.html", jobs=_job_choices())

    @app.post("/compare")
    def compare_submit():
        # Upload variant follows the public upload rule; selecting
        # existing jobs follows the read/download token rule.
        if request.files.get("apk_v1") or request.files.get("apk_v2"):
            old_job = _scan_uploaded_apk("apk_v1")
            new_job = _scan_uploaded_apk("apk_v2")
            # Identical APK on both sides is a valid compare: the
            # result carries the "identical APK" warning, verdict
            # unchanged and zero deltas. (Selecting the same existing
            # job twice in the dropdowns is still a 400.)
            comparison = compare_jobs(old_job, new_job)
            compare_store.save(comparison)
            return redirect(url_for("compare_result",
                                    compare_id=comparison.compare_id))
        require_token()
        selected = request.form.getlist("selected")
        if len(selected) == 2:
            old_id, new_id = selected[0], selected[1]
            # History is newest first; compare oldest -> newest.
            try:
                if store.load(old_id).created_at > store.load(new_id).created_at:
                    old_id, new_id = new_id, old_id
            except (FileNotFoundError, ValueError):
                pass  # load_or_404 in _run_compare reports it
        else:
            old_id = request.form.get("old_job", "")
            new_id = request.form.get("new_job", "")
            if not old_id or not new_id:
                abort(400, description=(
                    "Select exactly two scans, or an old and a new build"))
        comparison = _run_compare(old_id, new_id)
        return redirect(url_for("compare_result",
                                compare_id=comparison.compare_id))

    @app.get("/compare/<compare_id>")
    def compare_result(compare_id: str):
        require_token()
        try:
            comparison = compare_store.load(compare_id)
        except (FileNotFoundError, ValueError):
            abort(404, description=f"No such comparison: {compare_id}")
        return render_template("compare_result.html",
                               c=comparison.to_dict())

    @app.get("/compare/<compare_id>/report_compare.pdf")
    def compare_report(compare_id: str):
        require_token()
        try:
            validate_compare_id(compare_id)
            path = compare_store.report_path(compare_id)
        except (FileNotFoundError, ValueError):
            abort(404, description=f"No such comparison: {compare_id}")
        return send_file(path, as_attachment=True,
                         download_name="report_compare.pdf",
                         mimetype="application/pdf")

    @app.get("/api/compare")
    def api_compare():
        require_token()
        old_id = request.args.get("old", "")
        new_id = request.args.get("new", "")
        if not old_id or not new_id:
            abort(400, description="old and new job ids are required")
        comparison = _run_compare(old_id, new_id)
        return jsonify(redact_obj(comparison.to_dict()))

    @app.get("/api/compare/<compare_id>")
    def api_compare_stored(compare_id: str):
        require_token()
        try:
            comparison = compare_store.load(compare_id)
        except (FileNotFoundError, ValueError):
            abort(404, description=f"No such comparison: {compare_id}")
        return jsonify(redact_obj(comparison.to_dict()))

    # --- Cloud scan (GitHub RAM, drag/drop) ------------------------------
    # The APK is staged locally (same dropzone as local scan), uploaded
    # to GitHub as a temporary release asset, scanned on the runner,
    # imported back, and the temporary asset is deleted. Pending
    # run->release mapping lives on disk so cleanup survives restarts.
    _cloud_pending_path = root / "_cloud_pending.json"

    def _cloud_pending() -> dict:
        try:
            return json.loads(
                _cloud_pending_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def _cloud_pending_save(pending: dict) -> None:
        try:
            _cloud_pending_path.parent.mkdir(parents=True, exist_ok=True)
            _cloud_pending_path.write_text(json.dumps(pending),
                                           encoding="utf-8")
        except OSError:
            logging.exception("cloud pending registry save failed")

    def _cloud_cleanup(run_id: int) -> None:
        pending = _cloud_pending()
        entry = pending.pop(str(run_id), None)
        if entry:
            _cloud_pending_save(pending)
            delete_temp_apk(entry.get("release_id"), entry.get("tag"))

    def _cloud_cleanup_stale() -> None:
        pending = _cloud_pending()
        cutoff = time.time() - 2 * 3600
        stale = [rid for rid, e in pending.items()
                 if float(e.get("created_at", 0)) < cutoff]
        for rid in stale:
            entry = pending.pop(rid)
            delete_temp_apk(entry.get("release_id"), entry.get("tag"))
        if stale:
            _cloud_pending_save(pending)

    @app.get("/cloud")
    def cloud_page():
        if cloud_configured():
            _cloud_cleanup_stale()
        return render_template("cloud.html",
                               configured=cloud_configured(),
                               repo=github_repo())

    @app.post("/api/cloud/start-staged")
    def api_cloud_start_staged():
        """Drag/drop flow: staged APK -> GitHub temp asset -> dispatch."""
        require_token()
        payload = request.get_json(silent=True) or {}
        upload_id = str(payload.get("upload_id") or "")
        if not upload_id:
            abort(400, description="Pehle APK drop karke upload karo")
        apk_path, meta = _load_staged(upload_id)
        try:
            run = start_cloud_scan_upload(
                apk_path, meta.get("filename") or "cloud.apk")
        except CloudScanError as exc:
            return jsonify(error=str(exc)), 400
        _delete_staged(upload_id)
        pending = _cloud_pending()
        pending[str(run["run_id"])] = {
            "release_id": run.get("release_id"), "tag": run.get("tag"),
            "created_at": time.time()}
        _cloud_pending_save(pending)
        return jsonify(run), 201

    @app.post("/api/cloud/start")
    def api_cloud_start():
        require_token()
        payload = request.get_json(silent=True) or {}
        try:
            run = start_cloud_scan(payload.get("apk_url", ""),
                                   payload.get("apk_name", ""))
        except CloudScanError as exc:
            return jsonify(error=str(exc)), 400
        return jsonify(run), 201

    @app.get("/api/cloud/status/<int:run_id>")
    def api_cloud_status(run_id: int):
        require_token()
        try:
            return jsonify(cloud_scan_status(run_id))
        except CloudScanError as exc:
            return jsonify(error=str(exc)), 400

    @app.post("/api/cloud/import/<int:run_id>")
    def api_cloud_import(run_id: int):
        require_token()
        try:
            job = import_cloud_result(run_id, store)
        except CloudScanError as exc:
            _cloud_cleanup(run_id)
            return jsonify(error=str(exc)), 400
        _cloud_cleanup(run_id)
        return jsonify(job_id=job.job_id, apk_name=job.apk_name), 201

    @app.post("/api/cloud/cleanup/<int:run_id>")
    def api_cloud_cleanup(run_id: int):
        """Delete the temporary GitHub asset after a failed run."""
        require_token()
        _cloud_cleanup(run_id)
        return jsonify(cleaned=True)

    @app.get("/catalog")
    def catalog_page():
        rules = get_catalog()
        return render_template("catalog.html", metadata=catalog_metadata(),
                               rules=rules,
                               categories=sorted({r.category for r in rules}))

    @app.get("/api/catalog")
    def api_catalog():
        return jsonify(metadata=catalog_metadata(),
                       rules=[r.to_dict() for r in get_catalog()])

    @app.get("/jobs/<job_id>/evaluation")
    def evaluation_page(job_id: str):
        # Research-gap UI removed at the owner's request (2026-12-28);
        # the JSON API below stays for programmatic use.
        load_or_404(job_id)
        return redirect(url_for("job_status", job_id=job_id))

    @app.get("/api/jobs/<job_id>/evaluation")
    def api_evaluation(job_id: str):
        require_token()
        job = load_or_404(job_id)
        return jsonify(redact_obj(research_gap_summary(job)))

    @app.errorhandler(413)
    def too_large(err):
        message = getattr(err, "description", None) or (
            "Upload is larger than the 200 MB limit. "
            "Upload an APK of 200 MB or smaller.")
        if request.path.startswith("/api/"):
            return jsonify(error=message, max_upload_mb=200), 413
        return (f"<!doctype html><title>APK too large</title>"
                f"<h1>APK too large</h1><p>{message}</p>"
                f'<p><a href="/">Back to AMASA</a></p>'), 413

    @app.errorhandler(HTTPException)
    def http_error(err):
        if request.path.startswith("/api/"):
            return jsonify(error=err.description or err.name), err.code
        return err

    @app.errorhandler(404)
    def not_found(err):
        if request.path.startswith("/api/"):
            return jsonify(error=str(err)), 404
        return err

    app.jinja_env.filters["redact"] = redact
    return app
