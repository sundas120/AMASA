"""Research-gap reporting/evaluation interfaces G1-G5 (P4) and the future
dataset-integration extension point.

Implemented vs planned is stated explicitly in every payload. Metrics that
need ground truth stay `pending` until independently labelled data is
supplied; nothing is fabricated. The runtime analyzer needs no LVDAndro,
CodeBERT, PyTorch, Transformers, GPU or trained model.
"""
from __future__ import annotations

from collections import Counter
from typing import Any, Optional

from .catalog import get_catalog
from .correlation import correlate
from .models import ENGINES, Job, ResultStatus
from .redaction import redact

# ---------------------------------------------------------------- G1
def evidence_inventory(job: Job) -> dict:
    """G1: unified evidence inventory preserving engine provenance."""
    items = []
    for r in job.results:
        for ev in r.evidence:
            items.append({
                "engine": r.engine, "rule_id": r.rule_id, "status": r.status.value,
                "evidence_id": ev.evidence_id, "reference": ev.reference,
                "location": ev.location, "kind": ev.kind,
                "excerpt_redacted": redact(ev.excerpt),
                "artifact_location": r.artifact_location,
            })
    return {
        "gap": "G1", "title": "Multi-engine evidence integration",
        "status": "implemented",
        "artifact_coverage": job.artifact_coverage,
        "evidence_count": len(items),
        "evidence_by_engine": dict(Counter(i["engine"] for i in items)),
        "evidence": items,
        "limitations": ("Engine-specific evidence is preserved with its origin; "
                        "items are inventoried, not merged into a single verdict."),
    }


# ---------------------------------------------------------------- G2/G4 metrics
def classification_metrics(predicted: dict[str, bool],
                           ground_truth: dict[str, bool]) -> dict:
    """Accuracy/precision/recall/F1/confusion matrix vs labelled truth.

    Only rule IDs present in BOTH mappings are scored; the denominator and
    exclusions are reported. Undefined ratios are None, never zero.
    """
    scored = sorted(set(predicted) & set(ground_truth))
    tp = sum(1 for k in scored if predicted[k] and ground_truth[k])
    fp = sum(1 for k in scored if predicted[k] and not ground_truth[k])
    fn = sum(1 for k in scored if not predicted[k] and ground_truth[k])
    tn = sum(1 for k in scored if not predicted[k] and not ground_truth[k])

    def ratio(num: int, den: int) -> Optional[float]:
        return None if den == 0 else num / den

    precision, recall = ratio(tp, tp + fp), ratio(tp, tp + fn)
    f1 = None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1 = 2 * precision * recall / (precision + recall)
    return {
        "scored_rules": len(scored),
        "excluded_predicted_only": len(set(predicted) - set(ground_truth)),
        "excluded_truth_only": len(set(ground_truth) - set(predicted)),
        "confusion_matrix": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "accuracy": ratio(tp + tn, len(scored)),
        "precision": precision, "recall": recall, "f1": f1,
        "false_positive_rate": ratio(fp, fp + tn),
    }


def _predicted(job: Job, mode: str) -> dict[str, bool]:
    rows = correlate(job)
    out: dict[str, bool] = {}
    for row in rows:
        found = sum(1 for e in ENGINES if row.statuses[e] == ResultStatus.FOUND)
        completed = sum(1 for e in ENGINES
                        if row.statuses[e] in (ResultStatus.FOUND, ResultStatus.NOT_FOUND))
        if mode == "any_engine":
            if completed:
                out[row.rule.rule_id] = found >= 1
        elif mode == "agreement_2plus":
            if completed:
                out[row.rule.rule_id] = found >= 2
        elif mode in ENGINES:
            if row.statuses[mode] in (ResultStatus.FOUND, ResultStatus.NOT_FOUND):
                out[row.rule.rule_id] = row.statuses[mode] == ResultStatus.FOUND
        else:
            raise ValueError(f"Unknown prediction mode {mode!r}")
    return out


def benchmark_evaluation(job: Job,
                         ground_truth: Optional[dict[str, bool]] = None) -> dict:
    """G2: offline decompiled-code evaluation vs labelled benchmark results."""
    if not ground_truth:
        return {"gap": "G2", "title": "Decompiled-code evaluation", "status": "pending",
                "reason": ("No independently labelled benchmark ground truth supplied. "
                           "Metrics are disabled rather than fabricated; source-code "
                           "labels are not assumed to transfer to compiled apps."),
                "metrics": None}
    return {"gap": "G2", "title": "Decompiled-code evaluation", "status": "implemented",
            "per_engine": {e: classification_metrics(_predicted(job, e), ground_truth)
                           for e in ENGINES},
            "combined_any_engine": classification_metrics(
                _predicted(job, "any_engine"), ground_truth)}


def false_positive_evaluation(job: Job,
                              ground_truth: Optional[dict[str, bool]] = None,
                              contextual_annotations: Optional[dict[str, bool]] = None) -> dict:
    """G4: individual vs combined vs combined+context, vs verified labels only."""
    if not ground_truth:
        return {"gap": "G4", "title": "False-positive reduction evaluation",
                "status": "pending",
                "reason": ("Precision/recall/false-positive rate require independently "
                           "verified labels. Cross-engine agreement is reported "
                           "separately and is not ground-truth verification."),
                "metrics": None}
    combined = _predicted(job, "agreement_2plus")
    result: dict[str, Any] = {
        "gap": "G4", "title": "False-positive reduction evaluation",
        "status": "implemented",
        "individual_engines": {e: classification_metrics(_predicted(job, e), ground_truth)
                               for e in ENGINES},
        "combined_agreement_2plus": classification_metrics(combined, ground_truth),
        "trade_off_note": ("Requiring agreement can raise precision while lowering "
                           "recall; the numbers above, not an assumption, decide."),
    }
    if contextual_annotations:
        annotated = {k: (v and contextual_annotations.get(k, True))
                     for k, v in combined.items()}
        result["combined_with_context"] = classification_metrics(annotated, ground_truth)
    else:
        result["combined_with_context"] = {
            "status": "pending", "reason": "No contextual annotations supplied."}
    return result


# ---------------------------------------------------------------- G3
def obfuscation_evaluation(variants: Optional[list[dict]] = None) -> dict:
    """G3: compare matched benchmark variants (labelled by the benchmark).

    Each variant: {name, obfuscated: bool (benchmark label), job: Job}.
    Obfuscation is never inferred from unusual class names.
    """
    if not variants:
        return {"gap": "G3", "title": "Obfuscation resilience evaluation",
                "status": "pending",
                "reason": ("No matched labelled benchmark variants imported yet. "
                           "Import unobfuscated/obfuscated pairs to enable comparison."),
                "variants": []}
    summaries = []
    for v in variants:
        job: Job = v["job"]
        rows = correlate(job)
        summaries.append({
            "name": v["name"],
            "benchmark_label_obfuscated": bool(v["obfuscated"]),
            "processing_status": job.status,
            "artifact_coverage": job.artifact_coverage,
            "results_recorded": len(job.results),
            "completed_evaluations": sum(
                1 for r in job.results if r.status.is_completed),
            "classification_counts": dict(Counter(
                r.classification.value for r in rows)),
        })
    return {"gap": "G3", "title": "Obfuscation resilience evaluation",
            "status": "implemented", "variants": summaries,
            "note": "Variant labels come from the benchmark, not from name heuristics."}


# ---------------------------------------------------------------- G5
def explainability_report(job: Job) -> dict:
    """G5: every finding with identity, evidence, classification, remediation."""
    catalog = {r.rule_id: r for r in get_catalog()}
    findings = []
    for r in job.results:
        if r.status != ResultStatus.FOUND:
            continue
        rule = catalog.get(r.rule_id)
        findings.append({
            "rule_id": r.rule_id,
            "title": rule.title if rule else None,
            "engine": r.engine,
            "classification": {"cwe": rule.cwe if rule else None,
                               "masvs": rule.masvs if rule else None,
                               "severity": rule.severity if rule else None,
                               "category": rule.category if rule else None},
            "evidence": [{"reference": e.reference, "kind": e.kind,
                          "excerpt_redacted": redact(e.excerpt)} for e in r.evidence],
            "analyzer_explanation": redact(r.explanation),
            "remediation": rule.remediation if rule else None,
            "rule_provenance": rule.provenance if rule else None,
            "limitations": r.error or ("Static indicator; observed evidence is "
                                       "distinguished from inferred conclusions and "
                                       "manually verified results via evidence kind."),
            "confidence": r.confidence,
        })
    return {"gap": "G5", "title": "Explainability", "status": "implemented",
            "finding_count": len(findings), "findings": findings}


def research_gap_summary(job: Job,
                         ground_truth: Optional[dict[str, bool]] = None,
                         variants: Optional[list[dict]] = None) -> dict:
    return {
        "G1": evidence_inventory(job),
        "G2": benchmark_evaluation(job, ground_truth),
        "G3": obfuscation_evaluation(variants),
        "G4": false_positive_evaluation(job, ground_truth),
        "G5": explainability_report(job),
        "runtime_requirements": ("No LVDAndro, CodeBERT, PyTorch, Transformers, GPU "
                                 "access or trained model is required at runtime."),
    }


# ------------------------------------------------- future dataset interface
def import_catalog_candidates(candidates: list[dict]) -> dict:
    """Reviewed-import gate for future dataset-derived catalog entries.

    Candidates are validated and returned as a review queue. They are NEVER
    automatically promoted into the approved catalog; a human reviewer must
    approve each entry and bump the catalog version in a separate change.
    Model training stays outside the runtime analyzer.
    """
    from .models import Rule
    existing = {r.rule_id for r in get_catalog()}
    accepted, rejected = [], []
    for cand in candidates:
        try:
            rule = Rule.from_dict({**cand, "provenance": "dataset_import_reviewed",
                                   "review_status": "pending_review"})
            if rule.rule_id in existing:
                raise ValueError("rule_id already exists in approved catalog")
            accepted.append(rule.to_dict())
        except Exception as exc:  # validation errors are reported, not hidden
            rejected.append({"candidate": cand.get("rule_id", "<unknown>"),
                             "error": str(exc)})
    return {"status": "awaiting_human_review", "promoted": 0,
            "review_queue": accepted, "rejected": rejected,
            "note": "No candidate was added to the approved catalog automatically."}
