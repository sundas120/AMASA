"""Four PDF reports per job (P2 + P3): one per engine + correlation.

Stored job data is untrusted input here (imported jobs, hand-edited
job.json, older versions): stored risk/coverage records are validated
before use and regenerated or replaced with an honest fallback note
instead of crashing report generation (audit 2026-12-30).  Any table
that is truncated says so in the report.
"""
from __future__ import annotations

import math
import os
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

from .catalog import catalog_metadata, get_catalog
from .correlation import _index_results, correlate, correlation_statistics
from .models import ENGINE_LABELS, ENGINES, Job, ResultStatus, SEVERITIES
from .pdf import LANDSCAPE, PdfDocument
from .redaction import redact
from .risk import compute_risk

_RISK_TABLE_LIMIT = 30
_COVERAGE_ROW_LIMIT = 50
_EVIDENCE_LIMIT = 10
_COVERAGE_VALUE_LIMIT = 500


def atomic_write_bytes(path: str | Path, data: bytes) -> Path:
    """Write via a unique temp file in the same directory + rename.

    Concurrent saves/regenerations of the same file must not share a
    fixed ``.tmp`` name (interleaved writes, lost renames); the rename
    is atomic, so readers only ever see a complete old or new file.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return path

REPORT_FILES = {
    "jadx": "report_jadx.pdf",
    "apktool": "report_apktool.pdf",
    "androguard": "report_androguard.pdf",
    "correlation": "report_correlation.pdf",
}


def _fmt_metric(value) -> str:
    return "undefined" if value is None else f"{value:.3f}"


def _job_header(doc: PdfDocument, job: Job, subtitle: str) -> None:
    doc.heading("AMASA Static Analysis Report", 1)
    doc.paragraph("Automated Mobile Application Security Analyzer - Static Analyzer Module")
    doc.paragraph(subtitle, bold=True)
    if job.synthetic:
        doc.paragraph("SYNTHETIC DEMONSTRATION DATA - generated fixtures, not a real APK scan.",
                      bold=True)
    doc.spacer(4)
    rows = [
        ["Job ID", str(job.job_id)],
        ["APK", redact(str(job.apk_name))],
        ["Package", str(job.package or "unknown")],
        ["APK SHA-256", str(job.apk_sha256)],
        ["APK size (MB)", str(job.apk_size_mb) if job.apk_size_mb is not None else "unknown"],
        ["Android API", str(job.android_api or "unknown")],
        ["Job status", str(job.status)],
        ["Created (UTC)", str(job.created_at)],
        ["Catalog version", catalog_metadata()["catalog_version"]],
    ]
    doc.table(["Field", "Value"], rows, col_widths=[130, 380], size=8.5)


def _is_number(value) -> bool:
    return (isinstance(value, (int, float)) and not isinstance(value, bool)
            and math.isfinite(float(value)))


def _is_valid_risk(risk) -> bool:
    """Structural validation of a stored risk_engine record.

    Every field _risk_section dereferences must exist with the right
    type; anything else (missing keys, strings where numbers belong,
    findings that are not a list of well-formed dicts, counts that
    disagree with the findings list) is rejected so the caller can
    regenerate instead of crashing or printing nonsense.
    """
    if not isinstance(risk, dict):
        return False
    for key in ("job_risk_score", "max_cvss", "max_epss_estimate"):
        if not _is_number(risk.get(key)):
            return False
    for key in ("adjusted_risk_score", "raw_pattern_risk",
                "adjusted_health", "raw_pattern_health",
                "max_amasa_index", "mean_amasa_index"):
        if key in risk and risk[key] is not None and not _is_number(risk[key]):
            return False
    if not isinstance(risk.get("note"), str):
        return False
    if "scoring_explanation" in risk and \
            not isinstance(risk["scoring_explanation"], str):
        return False
    actions = risk.get("ssvc_actions")
    if not isinstance(actions, dict) or any(
            not _is_number(actions.get(a)) for a in ("Act", "Attend", "Track")):
        return False
    findings = risk.get("findings")
    if not isinstance(findings, list):
        return False
    if risk.get("findings_scored") != len(findings):
        return False
    for f in findings:
        if not isinstance(f, dict):
            return False
        if not isinstance(f.get("rule_id"), str) or \
                not isinstance(f.get("severity"), str):
            return False
        for key in ("cvss_score", "epss_estimate", "lev_estimate",
                    "composite_risk"):
            if not _is_number(f.get(key)):
                return False
        if f.get("amasa_index") is not None and \
                not _is_number(f.get("amasa_index")):
            return False
        dread, ssvc = f.get("dread"), f.get("ssvc")
        if not isinstance(dread, dict) or not _is_number(dread.get("average")):
            return False
        if not isinstance(ssvc, dict) or not isinstance(ssvc.get("action"), str):
            return False
    return True


def _validated_risk(job: Job) -> tuple[dict | None, str]:
    """(risk, note): stored risk if valid, else regenerated, else None."""
    raw = job.raw_outputs if isinstance(job.raw_outputs, dict) else {}
    stored = raw.get("risk_engine")
    if stored is not None and _is_valid_risk(stored):
        return stored, ""
    try:
        regenerated = compute_risk(job)
    except Exception:
        return None, ("Risk Engine data was unavailable: the stored "
                      "record was missing/invalid and regeneration "
                      "from the stored results failed. No risk score "
                      "is reported rather than an invented one.")
    if stored is not None:
        return regenerated, ("Note: the stored Risk Engine record was "
                             "invalid or incomplete, so these values "
                             "were regenerated from the stored results.")
    return regenerated, ""


def _risk_section(doc: PdfDocument, job: Job) -> None:
    risk, note = _validated_risk(job)
    doc.heading("Risk Engine (EPSS / SSVC / LEV / DREAD / CVSS)", 2)
    if risk is None:
        doc.paragraph(note)
        return
    if note:
        doc.paragraph(note)
    doc.paragraph(
        f"Adjusted risk (analyst triage) "
        f"{risk.get('adjusted_risk_score', risk['job_risk_score'])}/100; "
        f"raw pattern risk {risk.get('raw_pattern_risk', risk['job_risk_score'])}/100; "
        f"adjusted health {risk.get('adjusted_health', 'N/A')}/100; "
        f"raw pattern health {risk.get('raw_pattern_health', 'N/A')}/100. "
        + risk.get("scoring_explanation", "") + " "
        f"Job risk score {risk['job_risk_score']}/100 over "
        f"{risk['findings_scored']} unique findings. SSVC actions: "
        f"Act {risk['ssvc_actions']['Act']}, Attend {risk['ssvc_actions']['Attend']}, "
        f"Track {risk['ssvc_actions']['Track']}. Highest CVSS estimate "
        f"{risk['max_cvss']}, highest EPSS estimate {risk['max_epss_estimate']}. "
        f"AMASA Index (round(70*(CVSS/10)+30*B, 1)) max "
        f"{risk.get('max_amasa_index') if risk.get('max_amasa_index') is not None else 'N/A'}, "
        f"mean {risk.get('mean_amasa_index') if risk.get('mean_amasa_index') is not None else 'N/A'}. "
        + risk["note"])
    findings = risk["findings"]
    if findings:
        doc.table(
            ["Rule", "Severity", "CVSS", "EPSS est.", "LEV est.",
             "DREAD avg", "SSVC", "AMASA Index", "Composite*"],
            [[f["rule_id"], f["severity"], str(f["cvss_score"]),
              str(f["epss_estimate"]), str(f["lev_estimate"]),
              str(f["dread"]["average"]), f["ssvc"]["action"],
              str(f["amasa_index"]) if f.get("amasa_index") is not None else "N/A",
              str(f["composite_risk"])]
             for f in findings[:_RISK_TABLE_LIMIT]],
            col_widths=[140, 70, 50, 70, 70, 75, 55, 80, 75], size=8)
        if len(findings) > _RISK_TABLE_LIMIT:
            doc.paragraph(
                f"Truncation note: showing the first {_RISK_TABLE_LIMIT} "
                f"of {len(findings)} scored findings in this table; "
                f"{len(findings) - _RISK_TABLE_LIMIT} finding(s) are "
                "omitted here (full list in the stored risk data).")
        doc.paragraph("*Composite is an internal experimental index, "
                      "not official/calibrated.")


def engine_report_pdf(job: Job, engine: str) -> bytes:
    if engine not in ENGINES:
        raise ValueError(f"Unknown engine {engine!r}")
    catalog = {r.rule_id: r for r in get_catalog()}
    # Merge any duplicate (engine, rule) records deterministically so
    # counts/findings are never double-counted or order-dependent.
    index, _duplicates = _index_results(job.results)
    results = sorted((rec for (eng, _rule), rec in index.items()
                      if eng == engine), key=lambda r: r.rule_id)
    by_status = Counter(r.status.value for r in results)
    findings = [r for r in results if r.status == ResultStatus.FOUND]
    sev_counts = Counter(catalog[r.rule_id].severity for r in findings if r.rule_id in catalog)

    doc = PdfDocument(title=f"{ENGINE_LABELS[engine]} Engine Report")
    _job_header(doc, job, f"Individual engine report: {ENGINE_LABELS[engine]}")

    versions = job.engine_versions if isinstance(job.engine_versions, dict) else {}
    durations = job.engine_durations if isinstance(job.engine_durations, dict) else {}
    doc.heading("Executive summary", 2)
    doc.paragraph(
        f"{ENGINE_LABELS[engine]} (version {versions.get(engine, 'unknown')}) "
        f"completed in {durations.get(engine, 'unknown')} seconds. "
        f"Of {len(results)} catalog rules recorded for this engine, "
        f"{by_status.get('FOUND', 0)} were reported as findings, "
        f"{by_status.get('NOT_FOUND', 0)} were evaluated with no finding, "
        f"{by_status.get('NOT_EVALUATED', 0)} were not evaluated, "
        f"{by_status.get('ENGINE_ERROR', 0)} errored and "
        f"{by_status.get('INCONCLUSIVE', 0)} were inconclusive. "
        "Findings are static-analysis indicators requiring analyst verification; "
        "they are not, by themselves, verified vulnerabilities.")
    doc.table(["Severity", "Findings"],
              [[s, str(sev_counts.get(s, 0))] for s in SEVERITIES],
              col_widths=[200, 120], size=8.5)

    doc.heading("Artifact coverage", 2)
    all_coverage = (job.artifact_coverage
                    if isinstance(job.artifact_coverage, dict) else {})
    coverage = all_coverage.get(engine, {})
    coverage_invalid = bool(coverage) and not isinstance(coverage, dict)
    if coverage_invalid:
        # Stored coverage of the wrong shape (imported/hand-edited job):
        # say so honestly instead of crashing on .items().
        doc.paragraph("The stored artifact-coverage record for this "
                      "engine was invalid (not a JSON object) and was "
                      "ignored; coverage is unknown, not complete.")
        coverage = {}
    if isinstance(coverage, dict) and coverage.get("truncation_warning"):
        doc.paragraph("WARNING: " + redact(str(coverage["truncation_warning"])),
                      bold=True)
    if coverage:
        items = sorted(coverage.items(), key=lambda kv: str(kv[0]))
        rows = []
        values_truncated = False
        for k, v in items[:_COVERAGE_ROW_LIMIT]:
            text = redact(str(v))
            if len(text) > _COVERAGE_VALUE_LIMIT:
                text = text[:_COVERAGE_VALUE_LIMIT] + "... [truncated]"
                values_truncated = True
            rows.append([str(k), text])
        doc.table(["Artifact", "Available / detail"], rows,
                  col_widths=[200, 310], size=8.5)
        if len(items) > _COVERAGE_ROW_LIMIT or values_truncated:
            doc.paragraph(
                f"Truncation note: showing {len(rows)} of {len(items)} "
                "coverage entries"
                + (f", with values capped at {_COVERAGE_VALUE_LIMIT} "
                   "characters" if values_truncated else "")
                + "; the full record is in the stored job data.")
    elif not coverage_invalid:
        doc.paragraph("No artifact-coverage record was supplied by this engine.")

    doc.heading("Findings by severity and category", 2)
    if not findings:
        doc.paragraph("No findings were reported by this engine for this job.")
    grouped: dict[tuple[str, str], list] = defaultdict(list)
    for r in findings:
        rule = catalog.get(r.rule_id)
        grouped[(rule.severity if rule else "INFO",
                 rule.category if rule else "UNKNOWN")].append(r)
    for severity in SEVERITIES:
        for (sev, category), group in sorted(grouped.items()):
            if sev != severity:
                continue
            doc.heading(f"{sev} - {category} ({len(group)})", 3)
            for r in sorted(group, key=lambda x: x.rule_id):
                rule = catalog.get(r.rule_id)
                doc.paragraph(f"{r.rule_id}: {rule.title if rule else 'Unknown rule'}", bold=True)
                if rule:
                    doc.paragraph(f"{rule.cwe or '-'} | {rule.masvs or '-'} | "
                                  f"provenance: {rule.provenance} | review: {rule.review_status}")
                    doc.paragraph(rule.description)
                if r.explanation:
                    doc.paragraph(f"Analyzer explanation: {redact(r.explanation)}")
                for ev in r.evidence[:_EVIDENCE_LIMIT]:
                    doc.bullet(f"Evidence [{ev.kind}] {redact(str(ev.reference))}"
                               + (f" - {redact(ev.excerpt)}" if ev.excerpt else ""))
                if len(r.evidence) > _EVIDENCE_LIMIT:
                    doc.paragraph(
                        f"Truncation note: showing {_EVIDENCE_LIMIT} of "
                        f"{len(r.evidence)} evidence items for this finding.")
                if _is_number(r.confidence):
                    doc.paragraph(f"Engine confidence: {float(r.confidence):.2f}")
                if rule:
                    doc.paragraph(f"Remediation: {rule.remediation}")
                doc.spacer(4)

    doc.heading("Rules not evaluated, errors and limitations", 2)
    problem = [r for r in results if r.status not in
               (ResultStatus.FOUND, ResultStatus.NOT_FOUND, ResultStatus.NOT_APPLICABLE)]
    if problem:
        doc.table(["Rule", "Status", "Reason / limitation"],
                  [[r.rule_id, r.status.value, redact(r.error)] for r in
                   sorted(problem, key=lambda x: x.rule_id)],
                  col_widths=[150, 110, 250], size=8)
    else:
        doc.paragraph("Every applicable rule was evaluated; no engine errors were recorded.")
    doc.paragraph("Unavailable detectors, missing artifacts and engine failures are reported "
                  "as NOT_EVALUATED / ENGINE_ERROR / INCONCLUSIVE and are never converted "
                  "to NOT_FOUND. Secret values in evidence excerpts are redacted.")
    return doc.to_bytes()


def correlation_report_pdf(job: Job) -> bytes:
    rows = correlate(job)
    stats = correlation_statistics(job, rows)
    doc = PdfDocument(title="Correlation Report", page_size=LANDSCAPE)
    _job_header(doc, job, "Consolidated correlation report (JADX + Apktool + Androguard)")

    doc.heading("Executive summary", 2)
    cc = stats["classification_counts"]
    doc.paragraph(
        f"Across {stats['total_catalog_rules']} shared catalog rules: "
        f"{cc['AGREEMENT_3']} reported by all three engines, "
        f"{cc['AGREEMENT_2']} by exactly two, {cc['SINGLE_ENGINE']} by a single engine, "
        f"{cc['NO_FINDING']} with no findings, and {cc['INSUFFICIENT_DATA']} with "
        "insufficient data. Agreement means multiple engines reported a corresponding "
        "finding; it does not establish a verified vulnerability. "
        f"Evidence-level matches: {stats['evidence_matched_agreements']} matched, "
        f"{stats['evidence_ambiguous_agreements']} ambiguous (same rule, unrelated "
        "locations - recorded separately below, not treated as the same finding).")

    _risk_section(doc, job)

    doc.heading("Per-engine evaluation coverage", 2)
    doc.table(
        ["Engine", "Applicable", "Completed", "Found", "Not found", "Not evaluated",
         "Error", "Inconclusive", "No record"],
        [[ENGINE_LABELS[e], str(v["applicable_rules"]), str(v["evaluated_completed"]),
          str(v["found"]), str(v["not_found"]), str(v["not_evaluated"]),
          str(v["engine_error"]), str(v["inconclusive"]), str(v["no_record"])]
         for e, v in stats["per_engine"].items()],
        col_widths=[110, 80, 80, 60, 80, 95, 60, 90, 80], size=8)

    doc.heading("Pairwise agreement statistics", 2)
    doc.paragraph("Only rules with comparable, completed evaluations (FOUND/NOT_FOUND) in "
                  "both engines enter each denominator; exclusions are shown. Undefined "
                  "metrics are reported as undefined, never zero. Accuracy, precision, "
                  "recall and false-positive rate are not reported without independently "
                  "labelled ground truth.")
    doc.table(
        ["Engine pair", "Comparable", "Excluded", "Both found", "Only A", "Only B",
         "Jaccard", "Cohen's kappa"],
        [[pair.replace("__", " vs "), str(v["comparable_rules"]), str(v["excluded_rules"]),
          str(v["both_found"]), str(v["only_a_found"]), str(v["only_b_found"]),
          _fmt_metric(v["jaccard"]), _fmt_metric(v["cohens_kappa"])]
         for pair, v in stats["pairwise"].items()],
        col_widths=[170, 85, 75, 80, 65, 65, 80, 100], size=8)

    doc.heading("Agreement by category", 2)
    doc.table(["Category", "AGREE_3", "AGREE_2", "SINGLE", "NO_FINDING", "INSUFFICIENT"],
              [[cat, str(v.get("AGREEMENT_3", 0)), str(v.get("AGREEMENT_2", 0)),
                str(v.get("SINGLE_ENGINE", 0)), str(v.get("NO_FINDING", 0)),
                str(v.get("INSUFFICIENT_DATA", 0))]
               for cat, v in stats["agreement_by_category"].items()],
              col_widths=[170, 100, 100, 100, 120, 130], size=8)

    doc.heading("Correlation matrix (one row per shared rule)", 2)
    matrix = []
    for r in rows:
        def short(engine: str) -> str:
            s = r.statuses[engine]
            return {"FOUND": "FOUND", "NOT_FOUND": "not found",
                    "NOT_APPLICABLE": "n/a", "NOT_EVALUATED": "not eval",
                    "ENGINE_ERROR": "ERROR", "INCONCLUSIVE": "inconcl."}.get(
                        s.value if s else "NO_RECORD", "no record")
        evidence = "; ".join(f"{e}: {', '.join(refs)}"
                             for e, refs in sorted(r.evidence_refs.items()))
        matrix.append([r.rule.rule_id, r.rule.title, short("jadx"), short("apktool"),
                       short("androguard"), r.classification.value,
                       r.evidence_agreement, redact(evidence) or "-"])
    doc.table(["Rule ID", "Title", "JADX", "Apktool", "Androguard", "Agreement",
               "Evidence", "Evidence references"],
              matrix, col_widths=[135, 230, 62, 68, 78, 105, 70, 210], size=7)

    doc.heading("Ambiguous matches and limitations", 2)
    ambiguous = [r for r in rows if r.ambiguous_matches]
    if ambiguous:
        for r in ambiguous:
            doc.bullet(f"{r.rule.rule_id}: {r.ambiguous_matches[0]}")
    else:
        doc.paragraph("No ambiguous evidence matches were recorded.")
    for note in stats["notes"]:
        doc.bullet(note)
    return doc.to_bytes()


def generate_all_reports(job: Job, out_dir: str | Path) -> dict[str, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    # Generate every PDF before writing any: a failure mid-set must
    # not leave a half-new, half-stale report set on disk.  Each file
    # is then replaced atomically via a unique temp name, so
    # concurrent regeneration of the same job cannot interleave.
    payloads = {engine: engine_report_pdf(job, engine) for engine in ENGINES}
    payloads["correlation"] = correlation_report_pdf(job)
    return {name: atomic_write_bytes(out / REPORT_FILES[name], data)
            for name, data in payloads.items()}
