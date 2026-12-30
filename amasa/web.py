"""Flask integration (P5): dashboard + job/engine/correlation/report routes.

Existing public routes are preserved in spirit (this scaffold had none to
preserve — see docs/P0_AUDIT.md). Job IDs are strictly validated, report
downloads are whitelisted to the four generated PDFs, and an optional
AMASA_API_TOKEN protects writes/downloads when deployed.
"""
from __future__ import annotations

import html
import json
import logging
import os
import re
import secrets
import tempfile
import threading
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
    # Continuous background location, all-files storage access and
    # notification-listener access are escalation-grade, not LOW.
    "ACCESS_BACKGROUND_LOCATION", "MANAGE_EXTERNAL_STORAGE",
    "BIND_NOTIFICATION_LISTENER", "BIND_NOTIFICATION_LISTENER_SERVICE",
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

    Dedupe by the FULL permission name: com.a.permission.READ and
    com.b.permission.READ are different permissions granted to
    different packages, so collapsing them by short name hid real
    declared permissions. Exact duplicates still collapse. Malformed
    entries (non-string/non-dict, bad risk/level) are skipped/coerced
    so a poisoned stored job cannot 500 the dashboard.
    """
    if isinstance(raw_permissions, (str, bytes)) or \
            not isinstance(raw_permissions, (list, tuple)):
        raw_permissions = [raw_permissions] if isinstance(
            raw_permissions, str) and raw_permissions.strip() else []
    by_full_name: dict[str, dict] = {}
    for item in raw_permissions:
        if isinstance(item, dict):  # demo rows are already shaped
            name = str(item.get("name") or "").strip()
            full_name = str(item.get("full_name") or name).strip()
            if not name or not full_name:
                continue
            risk = str(item.get("risk") or "INFO").upper()
            if risk not in _PERMISSION_RISK_ORDER:
                risk = "INFO"
            try:
                level = int(item.get("level") or 10)
            except (TypeError, ValueError):
                level = 10
            row = {"name": name, "full_name": full_name, "risk": risk,
                   "level": max(0, min(100, level))}
        else:
            if not isinstance(item, str) or not item.strip():
                continue
            row = _permission_risk(item)
        existing = by_full_name.get(row["full_name"])
        if existing is None or (
                _PERMISSION_RISK_ORDER.get(row["risk"], 9)
                < _PERMISSION_RISK_ORDER.get(existing["risk"], 9)):
            by_full_name[row["full_name"]] = row
    return sorted(by_full_name.values(),
                  key=lambda r: (_PERMISSION_RISK_ORDER.get(r["risk"], 9),
                                 r["name"], r["full_name"]))


def _as_dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _as_number(value, default=None):
    if isinstance(value, bool):
        return default
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _sanitize_components(raw) -> dict | None:
    """Component counts from a stored job: numbers only, known keys."""
    if not isinstance(raw, dict) or not raw:
        return None
    cleaned = {}
    for key in ("Activities", "Services", "Receivers", "Providers"):
        value = _as_number(raw.get(key), 0)
        cleaned[key] = max(0, int(value)) if value is not None else 0
    # Keep any extra numeric component kinds for the donut.
    for key, value in raw.items():
        if key not in cleaned and isinstance(key, str):
            number = _as_number(value)
            if number is not None:
                cleaned[key] = max(0, int(number))
    return cleaned if any(cleaned.values()) else cleaned


def _sanitize_extraction(raw) -> dict:
    """Extraction plan dict with template-safe types (no 500s)."""
    if not isinstance(raw, dict) or not raw:
        try:
            raw = extraction_plan()
        except Exception:
            raw = {}
    cleaned: dict = {
        "mode": str(raw.get("mode") or "unknown"),
        "reason": str(raw.get("reason") or ""),
    }
    for key in ("total_ram_mb", "available_ram_mb", "jadx_threads",
                "external_wall_seconds", "engine_timeout_seconds"):
        value = _as_number(raw.get(key))
        if value is not None:
            cleaned[key] = int(value)
    for key in ("heap_mb", "memory_budget_mb"):
        budgets = _as_dict(raw.get(key))
        cleaned_budgets = {}
        for name, value in budgets.items():
            number = _as_number(value)
            if isinstance(name, str) and number is not None:
                cleaned_budgets[name] = int(number)
        if cleaned_budgets:
            cleaned[key] = cleaned_budgets
    if isinstance(raw.get("ram_warning"), str) and raw["ram_warning"]:
        cleaned["ram_warning"] = raw["ram_warning"]
    statuses = _as_dict(raw.get("engine_status"))
    cleaned["engine_status"] = {
        str(k): str(v) for k, v in statuses.items()
        if isinstance(k, str)}
    return cleaned


def _sanitize_risk(raw, job) -> dict:
    """Risk dict with template-safe types; recompute if malformed."""
    if not isinstance(raw, dict) or not raw:
        try:
            raw = compute_risk(job)
        except Exception:
            raw = {}
    if not isinstance(raw, dict):
        raw = {}
    risk = dict(raw)
    findings = []
    for item in raw.get("findings") or []:
        if not isinstance(item, dict):
            continue
        finding = dict(item)
        finding["dread"] = _as_dict(item.get("dread"))
        finding["ssvc"] = _as_dict(item.get("ssvc"))
        findings.append(finding)
    risk["findings"] = findings
    actions = _as_dict(raw.get("ssvc_actions"))
    risk["ssvc_actions"] = {
        name: int(_as_number(actions.get(name), 0) or 0)
        for name in ("Act", "Attend", "Track")}
    for key in ("job_risk_score", "adjusted_risk_score",
                "raw_pattern_risk", "findings_scored", "max_cvss",
                "max_epss_estimate", "adjusted_health"):
        value = _as_number(raw.get(key))
        if value is not None:
            risk[key] = value
    risk.setdefault("job_risk_score", 0)
    risk.setdefault("findings_scored", len(findings))
    risk.setdefault("max_cvss", 0)
    risk.setdefault("max_epss_estimate", 0)
    return risk


def _engine_notices(job: Job, stats: dict) -> list[dict]:
    """Plain-language partial/timeout explanation per engine.

    "Apktool 11/58, 47 not eval." on its own reads like a broken tool.
    Say what happened: how many rules were evaluated, that
    NOT_EVALUATED means "could not check" (never "safe"), and why --
    timeout vs partial artifacts -- when the scan recorded it.
    """
    raw_outputs = _as_dict(getattr(job, "raw_outputs", None))
    extraction = _as_dict(raw_outputs.get("extraction"))
    statuses = _as_dict(extraction.get("engine_status"))
    timeout_s = _as_number(extraction.get("engine_timeout_seconds"))
    notices = []
    per_engine = _as_dict(_as_dict(stats).get("per_engine"))
    coverage_all = _as_dict(getattr(job, "artifact_coverage", None))
    for engine in ENGINES:
        v = _as_dict(per_engine.get(engine))
        v = {key: int(_as_number(v.get(key), 0) or 0) for key in
             ("evaluated_completed", "applicable_rules", "not_evaluated",
              "engine_error", "found")}
        status = str(statuses.get(engine) or "")
        cov = _as_dict(coverage_all.get(engine))
        detail = ""
        raw = raw_outputs.get(engine)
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
    raw_outputs = _as_dict(getattr(job, 'raw_outputs', None))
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
        location = next((refs[0] for refs in row.evidence_refs.values()
                         if isinstance(refs, (list, tuple)) and refs), "-")
        findings.append({
            "rule_id": row.rule.rule_id, "title": row.rule.title,
            "cwe": getattr(row.rule, "cwe", None) or "-",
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
        components: dict | None = _sanitize_components(DEMO_COMPONENTS)
        raw_permissions = DEMO_PERMISSIONS
    else:
        components = _sanitize_components(raw_outputs.get("components"))
        if components is not None and not any(components.values()):
            components = None
        raw_permissions = raw_outputs.get("permissions") or []
        if isinstance(raw_permissions, str):
            raw_permissions = [raw_permissions]
        elif not isinstance(raw_permissions, (list, tuple)):
            raw_permissions = []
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
    total_components = sum(
        v for v in donut_source.values()
        if isinstance(v, (int, float)) and not isinstance(v, bool)) or 1
    donut_parts, acc, colors = [], 0.0, ["#33566e", "#7fa3a1", "#b7c3cf", "#4a5a6a"]
    for (name, count), color in zip(donut_source.items(), colors):
        pct = 100 * count / total_components
        donut_parts.append(f"{color} {acc:.1f}% {acc + pct:.1f}%")
        acc += pct

    risk = _sanitize_risk(raw_outputs.get("risk_engine"), job)
    # Headline health is the adjusted (triage) number; raw pattern health
    # stays visible so nothing is hidden. Older stored jobs without the
    # adjusted fields fall back to the raw number.
    adjusted_health = _as_number(risk.get("adjusted_health"), health)
    if adjusted_health is None:
        adjusted_health = health
    adjusted_health = max(0, min(100, round(adjusted_health)))
    adjusted_grade = ("A" if adjusted_health >= 90 else
                      "B+" if adjusted_health >= 80 else
                      "B" if adjusted_health >= 70 else
                      "C" if adjusted_health >= 55 else "D")
    return {
        "job": job, "stats": stats, "health": adjusted_health,
        "extraction": _sanitize_extraction(raw_outputs.get("extraction")),
        "grade": adjusted_grade, "raw_pattern_health": health,
        "severity_counts": {s: severity_counts.get(s, 0) for s in SEVERITIES},
        "total_findings": len(found_rows),
        "evaluation_coverage": evaluation_coverage,
        "compliance": evaluation_coverage,  # legacy alias, label is coverage
        "truncation_warnings": [
            f"{ENGINE_LABELS.get(e, e)}: {c['truncation_warning']}"
            for e, c in _as_dict(
                getattr(job, "artifact_coverage", None)).items()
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
        "cloud_configured": cloud_configured(),
        "pipeline_status": (
            "not_evaluated" if completed == 0 else
            "partial" if completed < applicable else "complete"),
        "findings_shown": len(findings),
        "findings_total": len(found_rows),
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

    def _token_matches(candidate) -> bool:
        token = os.environ.get("AMASA_API_TOKEN") or ""
        if not token:
            return True
        if not isinstance(candidate, str) or not candidate:
            return False
        return secrets.compare_digest(candidate, token)

    def require_token() -> None:
        """When AMASA_API_TOKEN is set, job data (HTML + API),
        writes/downloads/history need it (header X-AMASA-Token, or
        ?token= which the UI stores in sessionStorage and then
        propagates as a header / on links). Constant-time compare."""
        if os.environ.get("AMASA_API_TOKEN") and not (
                _token_matches(request.headers.get("X-AMASA-Token"))
                or _token_matches(request.args.get("token"))
                or _token_matches(request.form.get("token"))):
            abort(401, description=(
                "Missing or invalid token. Open this page with "
                "?token=<AMASA_API_TOKEN> once; the UI then keeps it "
                "in sessionStorage for this tab."))

    def _redirect_with_token(url: str):
        """Propagate a ?token=/form token across server redirects so
        the browser lands authorized (header-only API clients keep
        using their header; nothing is embedded for them)."""
        candidate = request.args.get("token") or request.form.get("token")
        if candidate and _token_matches(candidate):
            sep = "&" if "?" in url else "?"
            from urllib.parse import quote
            url = f"{url}{sep}token={quote(candidate, safe='')}"
        return redirect(url)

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
        if not _token_matches(request.headers.get("X-AMASA-Token")):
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
            require_token()
        elif os.environ.get("AMASA_API_TOKEN") and not (
                _token_matches(request.headers.get("X-AMASA-Token"))
                or _token_matches(request.args.get("token"))):
            # Home would render the newest job: without a token show
            # only the empty landing page, never job data. Adding
            # ?token= once unlocks it (UI stores it in sessionStorage).
            return render_template(
                "empty.html", cloud_configured=cloud_configured())
        if requested:
            job = load_or_404(requested)
            return render_template("dashboard.html", **dashboard_context(job))
        real = [j for j in store.list_jobs() if j != DEMO_JOB_ID]
        # A corrupt/poisoned stored job must never 500 the home page
        # (issue 2): try newest first, skip anything unloadable.
        def _mtime(job_id):
            try:
                return (store.root / job_id / "job.json").stat().st_mtime
            except OSError:
                return 0
        real.sort(key=_mtime, reverse=True)
        for job_id in real:
            try:
                return render_template(
                    "dashboard.html",
                    **dashboard_context(store.load(job_id)))
            except Exception:
                continue
        return render_template("empty.html",
                               cloud_configured=cloud_configured())

    @app.get("/jobs/<job_id>")
    def job_status(job_id: str):
        require_token()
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
        return jsonify(redact_obj(_sanitize_risk(
            _as_dict(getattr(job, "raw_outputs", None)).get("risk_engine"),
            job)))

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
    try:
        _MAX_STAGED_UPLOADS = max(1, int(os.environ.get(
            "AMASA_MAX_STAGED_UPLOADS", "20")))
    except ValueError:
        _MAX_STAGED_UPLOADS = 20
    staged_dir = root / "_staged_uploads"
    # Double-consume guard: one staged upload may be claimed by exactly
    # one scan/compare/cloud start, even under concurrent requests.
    _staged_lock = threading.RLock()
    _staged_claimed: set[str] = set()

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
            _delete_staged(upload_id)  # prune malformed entry
            abort(404, description="Upload not found or expired. "
                                   "Please upload the APK again.")
        if not isinstance(meta, dict):
            _delete_staged(upload_id)
            abort(404, description="Upload not found or expired. "
                                   "Please upload the APK again.")
        created = _as_number(meta.get("created_at"), 0) or 0
        if time.time() - created > _STAGED_TTL_SECONDS:
            _delete_staged(upload_id)
            abort(404, description="Upload expired. "
                                   "Please upload the APK again.")
        return apk_path, meta

    def _delete_staged(upload_id: str) -> None:
        for path in _staged_paths(upload_id):
            _unlink_quietly(path)

    def _claim_staged(upload_id: str) -> tuple[Path, dict]:
        """Atomically claim a staged upload for one consumer."""
        with _staged_lock:
            if upload_id in _staged_claimed:
                abort(409, description=(
                    "This upload is already being scanned. "
                    "Wait for that scan, or upload the APK again."))
            apk_path, meta = _load_staged(upload_id)
            _staged_claimed.add(upload_id)
            return apk_path, meta

    def _release_staged(upload_id: str) -> None:
        with _staged_lock:
            _staged_claimed.discard(upload_id)

    def _claim_staged_pair(old_id: str, new_id: str):
        with _staged_lock:
            if old_id in _staged_claimed or new_id in _staged_claimed:
                abort(409, description=(
                    "One of these uploads is already being scanned. "
                    "Wait for that scan, or upload the APKs again."))
            old = _load_staged(old_id)
            new = _load_staged(new_id)
            _staged_claimed.update((old_id, new_id))
            return old, new

    def _scan_staged(upload_id: str):
        apk_path, meta = _load_staged(upload_id)
        return _scan_apk_path(apk_path, meta.get("filename") or "app.apk")

    # --- Background scan jobs -------------------------------------------
    # Scanning runs in a server-side thread, NOT inside the browser
    # request: navigating to another page (or closing the tab) must
    # never cancel a scan (owner report 2026-12-30). The browser only
    # starts the job and polls /api/scans/<id>; every page shows a
    # banner with elapsed seconds and the result link when done.
    _scan_jobs_path = root / "_scan_jobs.json"
    _scan_jobs_lock = threading.RLock()
    _SCAN_JOB_TTL = 3600
    try:
        _MAX_CONCURRENT_SCANS = max(1, int(os.environ.get(
            "AMASA_MAX_CONCURRENT_SCANS", "2")))
    except ValueError:
        _MAX_CONCURRENT_SCANS = 2
    # Local background scans are RAM-heavy: cap concurrency, queue rest.
    _scan_semaphore = threading.BoundedSemaphore(_MAX_CONCURRENT_SCANS)
    app.config["AMASA_MAX_CONCURRENT_SCANS"] = _MAX_CONCURRENT_SCANS
    app.config["AMASA_MAX_STAGED_UPLOADS"] = _MAX_STAGED_UPLOADS

    def _scan_jobs_load() -> dict:
        """Load registry, pruning malformed entries (never 500)."""
        with _scan_jobs_lock:
            try:
                data = json.loads(
                    _scan_jobs_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return {}
            if not isinstance(data, dict):
                return {}
            cleaned = {}
            for key, entry in data.items():
                if not isinstance(key, str) or not isinstance(entry, dict):
                    continue
                if entry.get("status") not in (
                        "queued", "running", "completed", "failed"):
                    continue
                entry = dict(entry)
                entry["scan_id"] = str(entry.get("scan_id") or key)
                for stamp in ("started_at", "finished_at"):
                    value = _as_number(entry.get(stamp))
                    entry[stamp] = value
                cleaned[key] = entry
            return cleaned

    def _scan_jobs_save(jobs: dict) -> None:
        with _scan_jobs_lock:
            try:
                _scan_jobs_path.parent.mkdir(parents=True, exist_ok=True)
                tmp = _scan_jobs_path.with_suffix(".tmp")
                tmp.write_text(json.dumps(jobs), encoding="utf-8")
                tmp.replace(_scan_jobs_path)
            except OSError:
                logging.exception("scan job registry save failed")

    # A restart kills worker threads; never leave a job "running"
    # forever after one.
    _boot_jobs = _scan_jobs_load()
    _boot_changed = False
    for _entry in _boot_jobs.values():
        if isinstance(_entry, dict) and _entry.get("status") in (
                "running", "queued"):
            _entry["status"] = "failed"
            _entry["error"] = ("Server restart ho gaya, scan ruk gaya. "
                               "APK dobara scan karo.")
            _entry["finished_at"] = time.time()
            _boot_changed = True
    if _boot_changed:
        _scan_jobs_save(_boot_jobs)

    def _scan_job_update(scan_id: str, **fields) -> dict:
        with _scan_jobs_lock:
            jobs = _scan_jobs_load()
            entry = jobs.get(scan_id) or {"scan_id": scan_id}
            entry.update(fields)
            jobs[scan_id] = entry
            cutoff = time.time() - _SCAN_JOB_TTL
            jobs = {k: v for k, v in jobs.items()
                    if isinstance(v, dict) and (
                        v.get("status") in ("running", "queued")
                        or (_as_number(v.get("finished_at"))
                            or _as_number(v.get("started_at")) or 0)
                        >= cutoff)}
            _scan_jobs_save(jobs)
            return dict(entry)

    def _scan_job_view(entry: dict) -> dict:
        view = dict(entry) if isinstance(entry, dict) else {}
        started = _as_number(view.get("started_at")) or time.time()
        end = _as_number(view.get("finished_at")) or time.time()
        view["elapsed_seconds"] = max(0, int(end - started))
        return view

    def _start_background_scan(kind: str, label: str, work) -> dict:
        scan_id = "scanbg-" + secrets.token_urlsafe(12)
        entry = _scan_job_update(
            scan_id, kind=kind, label=label, status="running",
            started_at=time.time(), finished_at=None, error=None,
            dashboard=None, compare_url=None, job_id=None)
        def _run():
            # Cloud scans run on GitHub RAM; only local/compare work
            # consumes a local concurrency slot (default cap 2).
            acquired = True
            if kind != "cloud":
                acquired = _scan_semaphore.acquire(blocking=False)
                if not acquired:
                    _scan_job_update(scan_id, status="queued")
                    _scan_semaphore.acquire()
                    acquired = True
                    _scan_job_update(scan_id, status="running")
            try:
                result = work() or {}
                _scan_job_update(scan_id, status="completed",
                                 finished_at=time.time(), **result)
            except HTTPException as exc:
                _scan_job_update(scan_id, status="failed",
                                 finished_at=time.time(),
                                 error=exc.description or exc.name)
            except Exception as exc:  # never die silently in a thread
                logging.exception("background scan failed")
                _scan_job_update(
                    scan_id, status="failed", finished_at=time.time(),
                    error=str(exc) or type(exc).__name__)
            finally:
                if kind != "cloud" and acquired:
                    try:
                        _scan_semaphore.release()
                    except ValueError:
                        pass
        threading.Thread(target=_run, daemon=True,
                         name=f"amasa-{scan_id}").start()
        return _scan_job_view(entry)

    @app.get("/api/scans/active")
    def api_scans_active():
        require_token()
        jobs = [v for v in _scan_jobs_load().values()
                if isinstance(v, dict)]
        jobs.sort(key=lambda v: _as_number(v.get("started_at")) or 0,
                  reverse=True)
        return jsonify(scans=[_scan_job_view(v) for v in jobs[:5]])

    @app.get("/api/scans/<scan_id>")
    def api_scan_status(scan_id: str):
        require_token()
        entry = _scan_jobs_load().get(scan_id)
        if not isinstance(entry, dict) or not entry:
            abort(404, description="Scan job not found")
        return jsonify(_scan_job_view(entry))

    @app.post("/api/uploads/stage")
    def api_stage_upload():
        """Stage an uploaded APK without scanning it yet."""
        require_token()
        _cleanup_staged()
        with _staged_lock:
            try:
                staged_count = sum(
                    1 for entry in staged_dir.iterdir()
                    if entry.is_file() and entry.suffix == ".apk")
            except OSError:
                staged_count = 0
        if staged_count >= _MAX_STAGED_UPLOADS:
            abort(429, description=(
                f"Too many staged uploads ({staged_count}/"
                f"{_MAX_STAGED_UPLOADS}). Scan one of them or wait for "
                "old uploads to expire (1 hour), then upload again."))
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
        """Scan a previously staged upload (user clicked Scan).

        ?background=1 (the browser UI) starts a server-side job and
        returns immediately, so page navigation cannot cancel it."""
        require_token()
        _apk_path, meta = _claim_staged(upload_id)
        if request.args.get("background") == "1":
            label = meta.get("filename") or "app.apk"
            def _work():
                try:
                    job = _scan_staged(upload_id)
                    return {"job_id": job.job_id,
                            "dashboard": f"/jobs/{job.job_id}",
                            "apk_name": job.apk_name}
                finally:
                    _delete_staged(upload_id)
                    _release_staged(upload_id)
            try:
                return jsonify(_start_background_scan(
                    "local", label, _work)), 202
            except BaseException:
                _release_staged(upload_id)
                raise
        try:
            job = _scan_staged(upload_id)
        except BaseException:
            _release_staged(upload_id)
            raise
        _delete_staged(upload_id)
        _release_staged(upload_id)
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
        # Claim both atomically before scanning either, so an expired
        # second upload does not waste a scan of the first and neither
        # upload can be double-consumed by a concurrent request.
        _claim_staged_pair(old_id, new_id)
        if payload.get("background"):
            def _work():
                try:
                    old_job = _scan_staged(old_id)
                    new_job = _scan_staged(new_id)
                    comparison = compare_jobs(old_job, new_job)
                    compare_store.save(comparison)
                    return {"compare_id": comparison.compare_id,
                            "compare_url": f"/compare/{comparison.compare_id}",
                            "verdict": comparison.data.get("verdict")}
                finally:
                    _delete_staged(old_id)
                    _delete_staged(new_id)
                    _release_staged(old_id)
                    _release_staged(new_id)
            try:
                return jsonify(_start_background_scan(
                    "compare", "Compare Builds", _work)), 202
            except BaseException:
                _release_staged(old_id)
                _release_staged(new_id)
                raise
        try:
            old_job = _scan_staged(old_id)
            new_job = _scan_staged(new_id)
            comparison = compare_jobs(old_job, new_job)
            compare_store.save(comparison)
        except BaseException:
            _release_staged(old_id)
            _release_staged(new_id)
            raise
        _delete_staged(old_id)
        _delete_staged(new_id)
        _release_staged(old_id)
        _release_staged(new_id)
        return jsonify(compare_id=comparison.compare_id,
                       compare_url=f"/compare/{comparison.compare_id}",
                       verdict=comparison.data.get("verdict")), 201

    @app.post("/upload")
    def upload_apk():
        """Browser upload: scan a real APK, then open its dashboard."""
        job = _scan_uploaded_apk()
        return _redirect_with_token(url_for("job_status", job_id=job.job_id))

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

    def _safe_mtime(job_id: str) -> float:
        try:
            return (store.root / job_id / "job.json").stat().st_mtime
        except OSError:
            return 0

    @app.get("/history")
    def scan_history():
        require_token()  # issue 13: gated when a token is configured
        jobs = []
        for job_id in store.list_jobs():
            try:
                job = store.load(job_id)
            except Exception:
                continue  # malformed stored job: skip, never 500
            jobs.append({
                "job_id": job.job_id, "apk_name": job.apk_name,
                "package": job.package, "created_at": job.created_at,
                "status": job.status, "synthetic": job.synthetic,
                "findings": len({r.rule_id for r in job.results
                                  if r.status == ResultStatus.FOUND}),
                "_mtime": _safe_mtime(job_id),
            })
        jobs.sort(key=lambda j: j.pop("_mtime"), reverse=True)
        return render_template("history.html", jobs=jobs)

    @app.get("/jobs/<job_id>/engines")
    def engine_summaries(job_id: str):
        require_token()
        job = load_or_404(job_id)
        stats = correlation_statistics(job)
        engines = []
        for name in ENGINES:
            v = dict(stats["per_engine"][name])
            applicable = v["applicable_rules"]
            v["name"] = name
            v["label"] = ENGINE_LABELS[name]
            versions = _as_dict(getattr(job, "engine_versions", None))
            v["version"] = str(versions.get(name)
                               or "version not recorded")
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
        require_token()
        job = load_or_404(job_id)
        rows = [r.to_dict() for r in correlate(job)]
        return render_template("correlation.html", job=job, rows=rows,
                               stats=correlation_statistics(job))

    @app.get("/api/jobs/<job_id>/correlation")
    def api_correlation(job_id: str):
        require_token()  # auth BEFORE loading (no existence oracle)
        job = load_or_404(job_id)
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
            except Exception:
                continue  # malformed stored job: skip, never 500
            choices.append({
                "job_id": job.job_id, "apk_name": job.apk_name,
                "package": job.package, "created_at": job.created_at,
                "synthetic": job.synthetic,
                "_mtime": _safe_mtime(job_id),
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
            return _redirect_with_token(url_for(
                "compare_result", compare_id=comparison.compare_id))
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
        return _redirect_with_token(url_for(
            "compare_result", compare_id=comparison.compare_id))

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
    _cloud_pending_lock = threading.RLock()

    def _cloud_pending() -> dict:
        """Load pending registry, pruning malformed entries."""
        with _cloud_pending_lock:
            try:
                data = json.loads(
                    _cloud_pending_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return {}
            if not isinstance(data, dict):
                return {}
            cleaned = {}
            for key, entry in data.items():
                if not isinstance(key, str) or not isinstance(entry, dict):
                    continue
                release_id = entry.get("release_id")
                if release_id is not None and (
                        isinstance(release_id, bool)
                        or _as_number(release_id) is None):
                    release_id = None
                tag = entry.get("tag")
                cleaned[key] = {
                    "release_id": (int(release_id)
                                   if release_id is not None else None),
                    "tag": tag if isinstance(tag, str) else None,
                    "created_at": _as_number(entry.get("created_at"), 0) or 0,
                }
            return cleaned

    def _cloud_pending_save(pending: dict) -> None:
        with _cloud_pending_lock:
            try:
                _cloud_pending_path.parent.mkdir(
                    parents=True, exist_ok=True)
                tmp = _cloud_pending_path.with_suffix(".tmp")
                tmp.write_text(json.dumps(pending), encoding="utf-8")
                tmp.replace(_cloud_pending_path)
            except OSError:
                logging.exception("cloud pending registry save failed")

    def _cloud_pending_add(run_id, release_id, tag) -> None:
        with _cloud_pending_lock:
            pending = _cloud_pending()
            pending[str(run_id)] = {
                "release_id": release_id, "tag": tag,
                "created_at": time.time()}
            _cloud_pending_save(pending)

    def _cloud_cleanup(run_id: int) -> None:
        with _cloud_pending_lock:
            pending = _cloud_pending()
            entry = pending.pop(str(run_id), None)
            if entry:
                _cloud_pending_save(pending)
        if entry:
            delete_temp_apk(entry.get("release_id"), entry.get("tag"))

    def _cloud_cleanup_stale() -> None:
        with _cloud_pending_lock:
            pending = _cloud_pending()
            cutoff = time.time() - 2 * 3600
            stale = [rid for rid, e in pending.items()
                     if (_as_number(e.get("created_at"), 0) or 0) < cutoff]
            entries = [pending.pop(rid) for rid in stale]
            if stale:
                _cloud_pending_save(pending)
        for entry in entries:
            delete_temp_apk(entry.get("release_id"), entry.get("tag"))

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
        apk_path, meta = _claim_staged(upload_id)
        label = meta.get("filename") or "cloud.apk"
        if payload.get("background"):
            # Whole cloud flow server-side: GitHub upload, dispatch,
            # poll, import, cleanup. Page navigation cannot cancel it.
            def _work():
                try:
                    run = start_cloud_scan_upload(apk_path, label)
                except CloudScanError as exc:
                    raise ValueError(str(exc)) from exc
                finally:
                    _delete_staged(upload_id)
                    _release_staged(upload_id)
                run_id = run["run_id"]
                _cloud_pending_add(run_id, run.get("release_id"),
                                   run.get("tag"))
                deadline = time.time() + 35 * 60
                try:
                    while time.time() < deadline:
                        status = cloud_scan_status(run_id)
                        if status.get("status") == "completed":
                            if status.get("conclusion") != "success":
                                raise ValueError(
                                    "Cloud scan fail ho gaya ("
                                    f"{status.get('conclusion')}). "
                                    "GitHub run log dekho.")
                            job = import_cloud_result(run_id, store)
                            return {"job_id": job.job_id,
                                    "dashboard": f"/jobs/{job.job_id}",
                                    "apk_name": job.apk_name,
                                    "run_id": run_id,
                                    "html_url": run.get("html_url")}
                        time.sleep(5)
                    raise ValueError("Cloud scan timeout ho gaya "
                                     "(35 minute). GitHub run dekho.")
                except CloudScanError as exc:
                    raise ValueError(str(exc)) from exc
                finally:
                    _cloud_cleanup(run_id)
            try:
                return jsonify(_start_background_scan(
                    "cloud", label, _work)), 202
            except BaseException:
                _release_staged(upload_id)
                raise
        try:
            run = start_cloud_scan_upload(apk_path, label)
        except CloudScanError as exc:
            _release_staged(upload_id)
            return jsonify(error=str(exc)), 400
        except BaseException:
            _release_staged(upload_id)
            raise
        _delete_staged(upload_id)
        _release_staged(upload_id)
        _cloud_pending_add(run["run_id"], run.get("release_id"),
                           run.get("tag"))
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
        require_token()
        # Research-gap UI removed at the owner's request (2026-12-28);
        # the JSON API below stays for programmatic use.
        load_or_404(job_id)
        return _redirect_with_token(url_for("job_status", job_id=job_id))

    @app.get("/api/jobs/<job_id>/evaluation")
    def api_evaluation(job_id: str):
        require_token()
        job = load_or_404(job_id)
        return jsonify(redact_obj(research_gap_summary(job)))

    def _error_page(err):
        code = getattr(err, "code", 500) or 500
        message = html.escape(str(
            getattr(err, "description", None)
            or getattr(err, "name", "Error")))
        title = html.escape(str(getattr(err, "name", "Error")))
        if request.path.startswith("/api/"):
            return jsonify(error=str(
                getattr(err, "description", None)
                or getattr(err, "name", "Error"))), code
        body = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{code} {title} - AMASA</title><style>
body{{margin:0;background:#f3f6fa;color:#10233b;font:14px/1.5 "Segoe UI",system-ui,Arial,sans-serif}}
.top{{display:flex;flex-wrap:wrap;gap:14px;align-items:center;padding:12px 20px;background:#fff;border-bottom:1px solid #dbe4ee}}
.top nav{{display:flex;flex-wrap:wrap;gap:12px}}a{{color:#4a7263;text-decoration:none;font-weight:700}}
main{{max-width:760px;margin:40px auto;padding:0 18px}}.card{{background:#fff;border:1px solid #dbe4ee;border-radius:12px;padding:24px}}
</style></head><body>
<header class="top"><b>AMASA MOBILE</b><nav data-error-nav>
<a href="/">Dashboard</a><a href="/history">Scan History</a>
<a href="/catalog">Rule Catalog</a><a href="/compare">Compare Builds</a>
<a href="/cloud">Cloud Scan</a></nav></header>
<main><section class="card"><h1>{code} — {title}</h1><p>{message}</p>
<p><a href="/">← Back to AMASA dashboard</a></p></section></main>
<script>
(function(){{try{{var t=new URLSearchParams(location.search).get('token');
if(t)sessionStorage.setItem('amasa-token',t);
var tok=sessionStorage.getItem('amasa-token');
if(tok)document.querySelectorAll('a[href^="/"]').forEach(function(a){{
var u=new URL(a.getAttribute('href'),location.origin);
u.searchParams.set('token',tok);a.href=u.pathname+u.search;}});}}catch(e){{}}}})();
</script></body></html>"""
        return body, code

    @app.errorhandler(413)
    def too_large(err):
        if not getattr(err, "description", None):
            err.description = ("Upload is larger than the 200 MB limit. "
                               "Upload an APK of 200 MB or smaller.")
        if request.path.startswith("/api/"):
            return jsonify(error=err.description, max_upload_mb=200), 413
        return _error_page(err)

    @app.errorhandler(HTTPException)
    def http_error(err):
        return _error_page(err)

    app.jinja_env.filters["redact"] = redact
    return app
