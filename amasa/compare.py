"""Compare Builds: rule-level diff between two scans of the same app.

Pure functions, no Flask. Honesty rules mirror the rest of AMASA:
- A rule that was NOT_EVALUATED / ENGINE_ERROR / NOT_APPLICABLE /
  INCONCLUSIVE on either side is "not comparable"; it is never counted
  as fixed or new.
- Findings are pattern indicators, not confirmed vulnerabilities.
- Missing risk values stay None, never zero.
- Output ordering is deterministic (severity, then rule_id) so JSON
  and PDF bytes are stable for the same input.
"""
from __future__ import annotations

import hashlib
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Optional

from .catalog import CATALOG_VERSION, get_catalog
from .correlation import _normalise_location, correlate
from .models import ENGINES, SEVERITIES, AgreementClass, Job, ResultStatus
from .pdf import PdfDocument
from .redaction import redact, redact_obj

_COMPARE_ID_RE = re.compile(r"^cmp-[0-9a-f]{16}$")
_SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}
_NOT_COMPARABLE = (ResultStatus.NOT_EVALUATED, ResultStatus.ENGINE_ERROR,
                   ResultStatus.NOT_APPLICABLE, ResultStatus.INCONCLUSIVE)
_FINDING_CLASSES = (AgreementClass.AGREEMENT_3, AgreementClass.AGREEMENT_2,
                    AgreementClass.SINGLE_ENGINE)

VERDICT_RULE = (
    "Verdict rule: 'regressed' if any new CRITICAL/HIGH finding is "
    "reported by two or more engines (AGREEMENT_2 or AGREEMENT_3) in "
    "the new build; 'improved' if there are fixed findings and no new "
    "findings; 'mixed' if there are both new and fixed findings (and "
    "no regressed trigger); 'unchanged' otherwise. Not-comparable "
    "rules (NOT_EVALUATED / ENGINE_ERROR / NOT_APPLICABLE / "
    "INCONCLUSIVE on either side) never count as new or fixed."
)

LIMITATIONS_LINE = (
    "Limitations: compare is rule-level per engine; no code-level diff; "
    "pattern indicators, not confirmed vulnerabilities; "
    "not-comparable rules are excluded from fixed/new."
)


def make_compare_id(old_job_id: str, new_job_id: str) -> str:
    digest = hashlib.sha256(f"{old_job_id}:{new_job_id}".encode()).hexdigest()
    return "cmp-" + digest[:16]


def validate_compare_id(compare_id: str) -> str:
    if not isinstance(compare_id, str) or not _COMPARE_ID_RE.match(compare_id):
        raise ValueError(f"Invalid compare id: {compare_id!r}")
    return compare_id


@dataclass
class Comparison:
    data: dict[str, Any] = field(default_factory=dict)

    @property
    def compare_id(self) -> str:
        return self.data.get("compare_id", "")

    def to_dict(self) -> dict[str, Any]:
        return self.data

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Comparison":
        if not isinstance(d, dict) or "compare_id" not in d:
            raise ValueError("comparison payload must be an object with compare_id")
        validate_compare_id(d["compare_id"])
        return cls(data=d)


def _catalog_version(job: Job) -> Optional[str]:
    v = job.raw_outputs.get("catalog_version")
    return str(v) if v else None


def _version_name(job: Job) -> Optional[str]:
    meta = job.raw_outputs.get("androguard_metadata") or {}
    v = job.raw_outputs.get("version_name") or meta.get("version_name")
    return str(v) if v else None


def _header(job: Job) -> dict[str, Any]:
    return {
        "job_id": job.job_id,
        "apk_name": job.apk_name,
        "apk_sha256": job.apk_sha256,
        "package": job.package or None,
        "version_name": _version_name(job),
        "scan_time": job.created_at,
        "catalog_version": _catalog_version(job) or CATALOG_VERSION,
        "catalog_version_known": _catalog_version(job) is not None,
        "synthetic": job.synthetic,
        "engine_versions": dict(sorted((job.engine_versions or {}).items())),
    }


def _rule_meta(rule) -> dict[str, Any]:
    return {"rule_id": rule.rule_id, "title": rule.title,
            "severity": rule.severity, "category": rule.category,
            "cwe": rule.cwe, "masvs": rule.masvs}


def _sort_key(entry: dict) -> tuple:
    return (_SEV_ORDER.get(entry.get("severity"), 99), entry.get("rule_id", ""))


def _evidence_locations(result) -> set[str]:
    if result is None:
        return set()
    return {_normalise_location(e.location or e.reference)
            for e in result.evidence if (e.location or e.reference)}


def _engine_status(job: Job, engine: str) -> dict[str, Any]:
    results = [r for r in job.results if r.engine == engine]
    counts = Counter(r.status.value for r in results)
    completed = counts.get("FOUND", 0) + counts.get("NOT_FOUND", 0)
    if not results or completed == 0:
        status = "NOT_EVALUATED"
    elif counts.get("NOT_EVALUATED") or counts.get("ENGINE_ERROR") \
            or counts.get("INCONCLUSIVE"):
        status = "partial"
    else:
        status = "completed"
    reasons = sorted({redact(r.error) for r in results
                      if r.status in _NOT_COMPARABLE and r.error})
    return {"status": status, "version": (job.engine_versions or {}).get(engine),
            "counts": {k: counts.get(k, 0) for k in
                       ("FOUND", "NOT_FOUND", "NOT_APPLICABLE",
                        "NOT_EVALUATED", "ENGINE_ERROR", "INCONCLUSIVE")},
            "reasons": reasons[:5]}


def _risk_values(job: Job) -> dict[str, Any]:
    risk = job.raw_outputs.get("risk_engine") or {}
    health = risk.get("adjusted_health")
    grade = None
    if isinstance(health, (int, float)):
        grade = ("A" if health >= 90 else "B+" if health >= 80 else
                 "B" if health >= 70 else "C" if health >= 55 else "D")
    return {
        "adjusted_risk": risk.get("adjusted_risk_score"),
        "health": health,
        "grade": grade,
        "amasa_index_top": risk.get("max_amasa_index"),
    }


def _delta(old_v, new_v):
    if isinstance(old_v, (int, float)) and isinstance(new_v, (int, float)):
        return round(new_v - old_v, 1)
    return None


def _permissions(job: Job) -> Optional[list[str]]:
    perms = job.raw_outputs.get("permissions")
    if isinstance(perms, list):
        return sorted({str(p) for p in perms})
    return None


def _components(job: Job):
    comps = job.raw_outputs.get("components")
    return comps if isinstance(comps, (dict, list)) and comps else None


def compare_jobs(old: Job, new: Job) -> Comparison:
    catalog = {r.rule_id: r for r in get_catalog()}
    warnings: list[str] = []
    if old.package and new.package and old.package != new.package:
        warnings.append(
            f"different packages: v1 is {old.package}, v2 is {new.package} "
            "- comparing different apps")
    if old.apk_sha256 == new.apk_sha256:
        warnings.append("identical APK: both scans have the same SHA-256")
    old_cat, new_cat = _catalog_version(old), _catalog_version(new)
    catalog_differs = bool(old_cat and new_cat and old_cat != new_cat)
    if catalog_differs:
        warnings.append(
            f"different catalog versions: v1 {old_cat}, v2 {new_cat} - "
            "diff covers only rule IDs present in both scans")

    old_rule_ids = {r.rule_id for r in old.results}
    new_rule_ids = {r.rule_id for r in new.results}
    if catalog_differs:
        rule_ids = sorted((old_rule_ids & new_rule_ids) & set(catalog))
    else:
        rule_ids = sorted(set(catalog))

    old_by = {(r.engine, r.rule_id): r for r in old.results}
    new_by = {(r.engine, r.rule_id): r for r in new.results}

    # ---- per-engine diff -------------------------------------------------
    engines: dict[str, Any] = {}
    for engine in ENGINES:
        buckets: dict[str, list[dict]] = {
            "new": [], "fixed": [], "persistent": [], "not_comparable": []}
        found_v1 = found_v2 = 0
        for rule_id in rule_ids:
            rule = catalog[rule_id]
            if engine not in rule.applicable_engines:
                continue
            o = old_by.get((engine, rule_id))
            n = new_by.get((engine, rule_id))
            o_status = o.status if o else None
            n_status = n.status if n else None
            if o_status == ResultStatus.FOUND:
                found_v1 += 1
            if n_status == ResultStatus.FOUND:
                found_v2 += 1
            entry = {**_rule_meta(rule),
                     "status_v1": o_status.value if o_status else "NO_RECORD",
                     "status_v2": n_status.value if n_status else "NO_RECORD"}
            if o_status in _NOT_COMPARABLE or n_status in _NOT_COMPARABLE \
                    or o_status is None or n_status is None:
                reasons = []
                for label, status, rec in (("v1", o_status, o), ("v2", n_status, n)):
                    if status in _NOT_COMPARABLE:
                        detail = redact(rec.error) if rec and rec.error else status.value
                        reasons.append(f"{engine} {status.value} in {label}: {detail}")
                    elif status is None:
                        reasons.append(f"{engine} NO_RECORD in {label}")
                entry["reason"] = "; ".join(reasons)
                buckets["not_comparable"].append(entry)
            elif n_status == ResultStatus.FOUND and o_status == ResultStatus.NOT_FOUND:
                entry["evidence_v2"] = sorted(
                    redact(e.reference) for e in n.evidence)
                buckets["new"].append(entry)
            elif o_status == ResultStatus.FOUND and n_status == ResultStatus.NOT_FOUND:
                entry["evidence_v1"] = sorted(
                    redact(e.reference) for e in o.evidence)
                buckets["fixed"].append(entry)
            elif o_status == ResultStatus.FOUND and n_status == ResultStatus.FOUND:
                o_loc, n_loc = _evidence_locations(o), _evidence_locations(n)
                entry["evidence_locations_added"] = sorted(n_loc - o_loc)
                entry["evidence_locations_removed"] = sorted(o_loc - n_loc)
                buckets["persistent"].append(entry)
            # NOT_FOUND in both: clean in both, not listed.
        for bucket in buckets.values():
            bucket.sort(key=_sort_key)
        engines[engine] = {
            "status_v1": _engine_status(old, engine),
            "status_v2": _engine_status(new, engine),
            "found_v1": found_v1, "found_v2": found_v2,
            "found_delta": found_v2 - found_v1,
            **buckets,
            "counts": {k: len(v) for k, v in buckets.items()},
        }

    # ---- correlation diff ------------------------------------------------
    old_rows = {r.rule.rule_id: r for r in correlate(old)}
    new_rows = {r.rule.rule_id: r for r in correlate(new)}
    corr_buckets: dict[str, list[dict]] = {
        "new_findings": [], "fixed_findings": [],
        "persistent_findings": [], "agreement_changed": [],
        "not_comparable": []}
    agreement_counts = {"v1": Counter(), "v2": Counter()}
    severity_counts = {"v1": Counter(), "v2": Counter()}
    for rule_id in rule_ids:
        rule = catalog[rule_id]
        o_row, n_row = old_rows.get(rule_id), new_rows.get(rule_id)
        if o_row is None or n_row is None:
            continue
        agreement_counts["v1"][o_row.classification.value] += 1
        agreement_counts["v2"][n_row.classification.value] += 1
        o_found = o_row.classification in _FINDING_CLASSES
        n_found = n_row.classification in _FINDING_CLASSES
        if o_found:
            severity_counts["v1"][rule.severity] += 1
        if n_found:
            severity_counts["v2"][rule.severity] += 1
        entry = {**_rule_meta(rule),
                 "agreement_v1": o_row.classification.value,
                 "agreement_v2": n_row.classification.value,
                 "engines_v1": sorted(e for e, s in o_row.statuses.items()
                                      if s == ResultStatus.FOUND),
                 "engines_v2": sorted(e for e, s in n_row.statuses.items()
                                      if s == ResultStatus.FOUND)}
        o_insufficient = o_row.classification == AgreementClass.INSUFFICIENT_DATA
        n_insufficient = n_row.classification == AgreementClass.INSUFFICIENT_DATA
        if o_insufficient or n_insufficient:
            if o_found or n_found or o_insufficient != n_insufficient:
                entry["reason"] = (
                    "INSUFFICIENT_DATA in "
                    + ("v1" if o_insufficient else "v2")
                    + " - not counted as new or fixed")
                corr_buckets["not_comparable"].append(entry)
            continue
        if n_found and not o_found:
            corr_buckets["new_findings"].append(entry)
        elif o_found and not n_found:
            corr_buckets["fixed_findings"].append(entry)
        elif o_found and n_found:
            corr_buckets["persistent_findings"].append(entry)
            if o_row.classification != n_row.classification:
                corr_buckets["agreement_changed"].append(entry)
    for bucket in corr_buckets.values():
        bucket.sort(key=_sort_key)

    correlation = {
        **corr_buckets,
        "counts": {k: len(v) for k, v in corr_buckets.items()},
        "agreement_counts": {
            side: {c.value: agreement_counts[side].get(c.value, 0)
                   for c in AgreementClass}
            for side in ("v1", "v2")},
        "severity_counts": {
            side: {s: severity_counts[side].get(s, 0) for s in SEVERITIES}
            for side in ("v1", "v2")},
    }

    # ---- risk delta --------------------------------------------------------
    risk_old, risk_new = _risk_values(old), _risk_values(new)
    risk = {"v1": risk_old, "v2": risk_new,
            "delta": {k: _delta(risk_old[k], risk_new[k])
                      for k in ("adjusted_risk", "health", "amasa_index_top")}}

    # ---- permissions & components -----------------------------------------
    old_perms, new_perms = _permissions(old), _permissions(new)
    if old_perms is None or new_perms is None:
        permissions = {"available": False, "added": [], "removed": [],
                       "v1": old_perms, "v2": new_perms}
    else:
        permissions = {"available": True,
                       "added": sorted(set(new_perms) - set(old_perms)),
                       "removed": sorted(set(old_perms) - set(new_perms)),
                       "v1": old_perms, "v2": new_perms}
    old_comps, new_comps = _components(old), _components(new)
    if isinstance(old_comps, dict) and isinstance(new_comps, dict):
        keys = sorted(set(old_comps) | set(new_comps))
        components = {"available": True, "kind": "counts",
                      "v1": old_comps, "v2": new_comps,
                      "delta": {k: (new_comps.get(k, 0) - old_comps.get(k, 0))
                                if isinstance(old_comps.get(k, 0), (int, float))
                                and isinstance(new_comps.get(k, 0), (int, float))
                                else None for k in keys},
                      "added": [], "removed": []}
    elif isinstance(old_comps, list) and isinstance(new_comps, list):
        components = {"available": True, "kind": "list",
                      "v1": sorted(map(str, old_comps)),
                      "v2": sorted(map(str, new_comps)),
                      "added": sorted(set(map(str, new_comps))
                                      - set(map(str, old_comps))),
                      "removed": sorted(set(map(str, old_comps))
                                        - set(map(str, new_comps))),
                      "delta": {}}
    else:
        components = {"available": False, "kind": None,
                      "v1": old_comps, "v2": new_comps,
                      "added": [], "removed": [], "delta": {}}

    # ---- verdict ------------------------------------------------------------
    regressed = any(
        e["severity"] in ("CRITICAL", "HIGH")
        and e["agreement_v2"] in ("AGREEMENT_2", "AGREEMENT_3")
        for e in corr_buckets["new_findings"])
    has_new = bool(corr_buckets["new_findings"])
    has_fixed = bool(corr_buckets["fixed_findings"])
    if regressed:
        verdict = "regressed"
    elif has_new and has_fixed:
        verdict = "mixed"
    elif has_fixed and not has_new:
        verdict = "improved"
    else:
        verdict = "unchanged"

    data = {
        "compare_id": make_compare_id(old.job_id, new.job_id),
        "old": _header(old), "new": _header(new),
        "warnings": warnings,
        "verdict": verdict,
        "verdict_rule": VERDICT_RULE,
        "engines": engines,
        "correlation": correlation,
        "risk": risk,
        "permissions": permissions,
        "components": components,
        "limitations": LIMITATIONS_LINE,
    }
    return Comparison(data=redact_obj(data))


# ---------------------------------------------------------------------------
# PDF report
# ---------------------------------------------------------------------------

def _fmt(value) -> str:
    return "N/A" if value is None else str(value)


def _finding_table(doc: PdfDocument, title: str, entries: list[dict],
                   extra: str | None = None) -> None:
    doc.heading(f"{title} ({len(entries)})", level=3)
    if not entries:
        doc.paragraph("None.")
        return
    headers = ["Rule", "Severity", "Title", "Agreement v1 -> v2"]
    if extra:
        headers.append(extra)
    rows = []
    for e in entries:
        row = [e["rule_id"], e["severity"], e["title"],
               f"{e.get('agreement_v1', e.get('status_v1', ''))} -> "
               f"{e.get('agreement_v2', e.get('status_v2', ''))}"]
        if extra == "Reason":
            row.append(e.get("reason", ""))
        elif extra == "Evidence change":
            added = ", ".join(e.get("evidence_locations_added", [])) or "-"
            removed = ", ".join(e.get("evidence_locations_removed", [])) or "-"
            row.append(f"+{added} / -{removed}")
        rows.append(row)
    doc.table(headers, rows)


def comparison_pdf_bytes(comparison: Comparison) -> bytes:
    d = comparison.to_dict()
    old, new = d["old"], d["new"]
    doc = PdfDocument(title="Compare Builds Report")
    doc.heading("Compare Builds", level=1)
    doc.paragraph(
        f"v1: {old['apk_name']} (job {old['job_id']}, "
        f"SHA-256 {old['apk_sha256'][:16]}..., package {_fmt(old['package'])}, "
        f"version {_fmt(old['version_name'])}, scanned {old['scan_time']}, "
        f"catalog {old['catalog_version']})")
    doc.paragraph(
        f"v2: {new['apk_name']} (job {new['job_id']}, "
        f"SHA-256 {new['apk_sha256'][:16]}..., package {_fmt(new['package'])}, "
        f"version {_fmt(new['version_name'])}, scanned {new['scan_time']}, "
        f"catalog {new['catalog_version']})")
    for warning in d["warnings"]:
        doc.bullet(f"WARNING: {warning}")
    doc.heading("Verdict", level=2)
    doc.paragraph(f"Verdict: {d['verdict']}", bold=True)
    doc.paragraph(d["verdict_rule"])
    doc.heading("Risk and health delta", level=2)
    risk = d["risk"]
    doc.table(["Metric", "v1", "v2", "Delta"], [
        ["Adjusted risk", _fmt(risk["v1"]["adjusted_risk"]),
         _fmt(risk["v2"]["adjusted_risk"]), _fmt(risk["delta"]["adjusted_risk"])],
        ["Health (grade)",
         f"{_fmt(risk['v1']['health'])} ({_fmt(risk['v1']['grade'])})",
         f"{_fmt(risk['v2']['health'])} ({_fmt(risk['v2']['grade'])})",
         _fmt(risk["delta"]["health"])],
        ["AMASA Index (top finding)", _fmt(risk["v1"]["amasa_index_top"]),
         _fmt(risk["v2"]["amasa_index_top"]),
         _fmt(risk["delta"]["amasa_index_top"])],
    ])
    corr = d["correlation"]
    doc.heading("Correlation diff", level=2)
    doc.table(["Agreement class", "v1", "v2"], [
        [cls, str(corr["agreement_counts"]["v1"][cls]),
         str(corr["agreement_counts"]["v2"][cls])]
        for cls in ("AGREEMENT_3", "AGREEMENT_2", "SINGLE_ENGINE",
                    "NO_FINDING", "INSUFFICIENT_DATA")])
    _finding_table(doc, "New findings", corr["new_findings"])
    _finding_table(doc, "Fixed findings", corr["fixed_findings"])
    _finding_table(doc, "Persistent findings", corr["persistent_findings"])
    _finding_table(doc, "Agreement changed", corr["agreement_changed"])
    _finding_table(doc, "Not comparable", corr["not_comparable"], extra="Reason")
    for engine in ENGINES:
        eng = d["engines"][engine]
        doc.heading(f"Engine diff: {engine}", level=2)
        doc.paragraph(
            f"v1 status {eng['status_v1']['status']} "
            f"(FOUND {eng['found_v1']}); v2 status "
            f"{eng['status_v2']['status']} (FOUND {eng['found_v2']}); "
            f"delta {eng['found_delta']:+d}")
        for reason in eng["status_v1"]["reasons"]:
            doc.bullet(f"v1: {reason}")
        for reason in eng["status_v2"]["reasons"]:
            doc.bullet(f"v2: {reason}")
        _finding_table(doc, "New", eng["new"])
        _finding_table(doc, "Fixed", eng["fixed"])
        _finding_table(doc, "Persistent", eng["persistent"],
                       extra="Evidence change")
        _finding_table(doc, "Not comparable", eng["not_comparable"],
                       extra="Reason")
    doc.heading("Permissions and components", level=2)
    perms = d["permissions"]
    if perms["available"]:
        doc.paragraph("Permissions added: "
                      + (", ".join(perms["added"]) or "none"))
        doc.paragraph("Permissions removed: "
                      + (", ".join(perms["removed"]) or "none"))
    else:
        doc.paragraph("Permissions not available for one or both scans.")
    comps = d["components"]
    if comps["available"] and comps["kind"] == "counts":
        doc.table(["Component", "v1", "v2", "Delta"], [
            [k, _fmt(comps["v1"].get(k)), _fmt(comps["v2"].get(k)),
             _fmt(comps["delta"].get(k))] for k in sorted(comps["delta"])])
    elif comps["available"]:
        doc.paragraph("Components added: " + (", ".join(comps["added"]) or "none"))
        doc.paragraph("Components removed: "
                      + (", ".join(comps["removed"]) or "none"))
    else:
        doc.paragraph("Components not available for one or both scans.")
    doc.heading("Limitations", level=2)
    doc.paragraph(d["limitations"])
    return doc.to_bytes()
