"""Four PDF reports per job (P2 + P3): one per engine + correlation."""
from __future__ import annotations

from collections import Counter, defaultdict
from pathlib import Path

from .catalog import catalog_metadata, get_catalog
from .correlation import correlate, correlation_statistics
from .models import ENGINE_LABELS, ENGINES, Job, ResultStatus, SEVERITIES
from .pdf import LANDSCAPE, PdfDocument
from .redaction import redact
from .risk import compute_risk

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
        ["Job ID", job.job_id],
        ["APK", job.apk_name],
        ["Package", job.package or "unknown"],
        ["APK SHA-256", job.apk_sha256],
        ["APK size (MB)", str(job.apk_size_mb) if job.apk_size_mb is not None else "unknown"],
        ["Android API", job.android_api or "unknown"],
        ["Job status", job.status],
        ["Created (UTC)", job.created_at],
        ["Catalog version", catalog_metadata()["catalog_version"]],
    ]
    doc.table(["Field", "Value"], rows, col_widths=[130, 380], size=8.5)


def _risk_section(doc: PdfDocument, job: Job) -> None:
    risk = job.raw_outputs.get("risk_engine") or compute_risk(job)
    doc.heading("Risk Engine (EPSS / SSVC / LEV / DREAD / CVSS)", 2)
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
    if risk["findings"]:
        doc.table(
            ["Rule", "Severity", "CVSS", "EPSS est.", "LEV est.",
             "DREAD avg", "SSVC", "AMASA Index", "Composite*"],
            [[f["rule_id"], f["severity"], str(f["cvss_score"]),
              str(f["epss_estimate"]), str(f["lev_estimate"]),
              str(f["dread"]["average"]), f["ssvc"]["action"],
              str(f["amasa_index"]) if f.get("amasa_index") is not None else "N/A",
              str(f["composite_risk"])] for f in risk["findings"][:30]],
            col_widths=[140, 70, 50, 70, 70, 75, 55, 80, 75], size=8)
        doc.paragraph("*Composite is an internal experimental index, "
                      "not official/calibrated.")


def engine_report_pdf(job: Job, engine: str) -> bytes:
    if engine not in ENGINES:
        raise ValueError(f"Unknown engine {engine!r}")
    catalog = {r.rule_id: r for r in get_catalog()}
    results = job.results_for(engine)
    by_status = Counter(r.status.value for r in results)
    findings = [r for r in results if r.status == ResultStatus.FOUND]
    sev_counts = Counter(catalog[r.rule_id].severity for r in findings if r.rule_id in catalog)

    doc = PdfDocument(title=f"{ENGINE_LABELS[engine]} Engine Report")
    _job_header(doc, job, f"Individual engine report: {ENGINE_LABELS[engine]}")

    doc.heading("Executive summary", 2)
    doc.paragraph(
        f"{ENGINE_LABELS[engine]} (version {job.engine_versions.get(engine, 'unknown')}) "
        f"completed in {job.engine_durations.get(engine, 'unknown')} seconds. "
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
    coverage = job.artifact_coverage.get(engine, {})
    if isinstance(coverage, dict) and coverage.get("truncation_warning"):
        doc.paragraph("WARNING: " + coverage["truncation_warning"], bold=True)
    if coverage:
        doc.table(["Artifact", "Available / detail"],
                  [[str(k), redact(str(v))] for k, v in sorted(coverage.items())],
                  col_widths=[200, 310], size=8.5)
    else:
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
                for ev in r.evidence:
                    doc.bullet(f"Evidence [{ev.kind}] {ev.reference}"
                               + (f" - {redact(ev.excerpt)}" if ev.excerpt else ""))
                if r.confidence is not None:
                    doc.paragraph(f"Engine confidence: {r.confidence:.2f}")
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
    written: dict[str, Path] = {}
    for engine in ENGINES:
        path = out / REPORT_FILES[engine]
        path.write_bytes(engine_report_pdf(job, engine))
        written[engine] = path
    path = out / REPORT_FILES["correlation"]
    path.write_bytes(correlation_report_pdf(job))
    written["correlation"] = path
    return written
