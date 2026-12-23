"""Cross-engine correlation and agreement statistics (P3).

Honesty rules:
- Agreement means multiple engines reported a corresponding finding.
  It does NOT establish a verified vulnerability.
- Rule-level agreement is distinguished from evidence-level agreement:
  two engines flagging the same rule in unrelated locations are recorded
  as rule-level agreement with ambiguous evidence matching, not as the
  same finding.
- Pairwise statistics include only rules with comparable, completed
  evaluations in BOTH engines. Denominators/exclusions are documented.
- Undefined metrics return None (rendered "undefined"), never zero.
- No accuracy/precision/recall/false-positive rate is reported here:
  that requires independently labelled ground truth (see evaluation.py).
"""
from __future__ import annotations

import itertools
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Optional

from .catalog import get_catalog
from .models import ENGINES, AgreementClass, EngineResult, Job, ResultStatus, Rule

_COMPLETED = (ResultStatus.FOUND, ResultStatus.NOT_FOUND)


def _normalise_location(loc: str) -> str:
    loc = (loc or "").strip().lower().replace("\\", "/")
    loc = re.sub(r":\d+$", "", loc)                 # drop line number
    loc = re.sub(r"\.(java|kt|smali|xml)$", "", loc)
    return loc.split("/")[-1]                        # basename / class name


@dataclass
class CorrelationRow:
    rule: Rule
    statuses: dict[str, Optional[ResultStatus]]     # None = no record at all
    classification: AgreementClass
    evidence_refs: dict[str, list[str]] = field(default_factory=dict)
    evidence_agreement: str = "n/a"   # matched | ambiguous | single | none | insufficient
    ambiguous_matches: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule.rule_id, "title": self.rule.title,
            "category": self.rule.category, "severity": self.rule.severity,
            "cwe": self.rule.cwe, "masvs": self.rule.masvs,
            "statuses": {e: (s.value if s else "NO_RECORD") for e, s in self.statuses.items()},
            "classification": self.classification.value,
            "evidence_refs": self.evidence_refs,
            "evidence_agreement": self.evidence_agreement,
            "ambiguous_matches": self.ambiguous_matches,
            "limitations": self.limitations,
        }


def correlate(job: Job, catalog: list[Rule] | None = None) -> list[CorrelationRow]:
    catalog = catalog or get_catalog()
    by_key: dict[tuple[str, str], EngineResult] = {}
    for r in job.results:
        by_key[(r.engine, r.rule_id)] = r

    rows: list[CorrelationRow] = []
    for rule in catalog:
        statuses: dict[str, Optional[ResultStatus]] = {}
        evidence_refs: dict[str, list[str]] = {}
        limitations: list[str] = []
        found_locations: dict[str, set[str]] = {}
        for engine in ENGINES:
            if engine not in rule.applicable_engines:
                statuses[engine] = ResultStatus.NOT_APPLICABLE
                continue
            rec = by_key.get((engine, rule.rule_id))
            if rec is None:
                statuses[engine] = None
                limitations.append(f"{engine}: no result record (missing != NOT_FOUND)")
                continue
            statuses[engine] = rec.status
            if rec.evidence:
                evidence_refs[engine] = [e.reference for e in rec.evidence]
                found_locations[engine] = {
                    _normalise_location(e.location or e.reference) for e in rec.evidence}
            if rec.error and rec.status not in _COMPLETED:
                limitations.append(f"{engine}: {rec.error}")

        applicable = [e for e in ENGINES if e in rule.applicable_engines]
        completed = [e for e in applicable if statuses[e] in _COMPLETED]
        found = [e for e in applicable if statuses[e] == ResultStatus.FOUND]

        if len(found) == 3:
            cls = AgreementClass.AGREEMENT_3
        elif len(found) == 2:
            cls = AgreementClass.AGREEMENT_2
        elif len(found) == 1:
            cls = AgreementClass.SINGLE_ENGINE
        elif completed:
            cls = AgreementClass.NO_FINDING
        else:
            cls = AgreementClass.INSUFFICIENT_DATA

        # Evidence-level agreement (separate from rule-level).
        ambiguous: list[str] = []
        if len(found) >= 2:
            loc_sets = [found_locations.get(e, set()) for e in found]
            shared = set.intersection(*loc_sets) if all(loc_sets) else set()
            if shared:
                ev_agreement = "matched"
            else:
                ev_agreement = "ambiguous"
                ambiguous.append(
                    "Engines reported the same rule but no shared evidence location; "
                    "treated as rule-level agreement only, not the same finding.")
        elif len(found) == 1:
            ev_agreement = "single"
        elif cls == AgreementClass.NO_FINDING:
            ev_agreement = "none"
        else:
            ev_agreement = "insufficient"

        rows.append(CorrelationRow(rule, statuses, cls, evidence_refs,
                                   ev_agreement, ambiguous, limitations))
    return rows


def jaccard(a_found: set[str], b_found: set[str]) -> Optional[float]:
    union = a_found | b_found
    if not union:
        return None  # undefined: neither engine found anything comparable
    return len(a_found & b_found) / len(union)


def cohens_kappa(pairs: list[tuple[bool, bool]]) -> Optional[float]:
    """Kappa over (engine A found?, engine B found?) for comparable rules."""
    n = len(pairs)
    if n == 0:
        return None
    both_yes = sum(1 for a, b in pairs if a and b)
    both_no = sum(1 for a, b in pairs if not a and not b)
    a_yes = sum(1 for a, _ in pairs if a)
    b_yes = sum(1 for _, b in pairs if b)
    po = (both_yes + both_no) / n
    pe = (a_yes / n) * (b_yes / n) + (1 - a_yes / n) * (1 - b_yes / n)
    if pe >= 1.0:
        return None  # undefined (no variance)
    return (po - pe) / (1 - pe)


def correlation_statistics(job: Job, rows: list[CorrelationRow] | None = None) -> dict:
    rows = rows if rows is not None else correlate(job)
    cls_counts = Counter(r.classification.value for r in rows)

    per_engine: dict[str, dict] = {}
    for engine in ENGINES:
        statuses = [r.statuses[engine] for r in rows]
        per_engine[engine] = {
            "applicable_rules": sum(1 for r in rows if engine in r.rule.applicable_engines),
            "evaluated_completed": sum(1 for s in statuses if s in _COMPLETED),
            "found": sum(1 for s in statuses if s == ResultStatus.FOUND),
            "not_found": sum(1 for s in statuses if s == ResultStatus.NOT_FOUND),
            "not_applicable": sum(1 for s in statuses if s == ResultStatus.NOT_APPLICABLE),
            "not_evaluated": sum(1 for s in statuses if s == ResultStatus.NOT_EVALUATED),
            "engine_error": sum(1 for s in statuses if s == ResultStatus.ENGINE_ERROR),
            "inconclusive": sum(1 for s in statuses if s == ResultStatus.INCONCLUSIVE),
            "no_record": sum(1 for s in statuses if s is None),
        }

    pairwise: dict[str, dict] = {}
    for a, b in itertools.combinations(ENGINES, 2):
        comparable = [r for r in rows
                      if r.statuses[a] in _COMPLETED and r.statuses[b] in _COMPLETED]
        a_found = {r.rule.rule_id for r in comparable if r.statuses[a] == ResultStatus.FOUND}
        b_found = {r.rule.rule_id for r in comparable if r.statuses[b] == ResultStatus.FOUND}
        pairs = [(r.statuses[a] == ResultStatus.FOUND,
                  r.statuses[b] == ResultStatus.FOUND) for r in comparable]
        pairwise[f"{a}__{b}"] = {
            "comparable_rules": len(comparable),
            "excluded_rules": len(rows) - len(comparable),
            "exclusion_reason": ("Rules without a completed evaluation (FOUND/NOT_FOUND) "
                                 "in both engines are excluded from the denominator."),
            "jaccard": jaccard(a_found, b_found),
            "cohens_kappa": cohens_kappa(pairs),
            "both_found": len(a_found & b_found),
            "only_a_found": len(a_found - b_found),
            "only_b_found": len(b_found - a_found),
        }

    def grouped(key) -> dict[str, dict[str, int]]:
        out: dict[str, Counter] = defaultdict(Counter)
        for r in rows:
            out[key(r)][r.classification.value] += 1
        return {k: dict(v) for k, v in sorted(out.items())}

    return {
        "total_catalog_rules": len(rows),
        "classification_counts": {c.value: cls_counts.get(c.value, 0)
                                  for c in AgreementClass},
        "rules_reported_by_all_three": cls_counts.get("AGREEMENT_3", 0),
        "rules_reported_by_exactly_two": cls_counts.get("AGREEMENT_2", 0),
        "rules_reported_by_only_one": cls_counts.get("SINGLE_ENGINE", 0),
        "rules_with_no_findings": cls_counts.get("NO_FINDING", 0),
        "insufficient_data_rules": cls_counts.get("INSUFFICIENT_DATA", 0),
        "evidence_matched_agreements": sum(1 for r in rows if r.evidence_agreement == "matched"),
        "evidence_ambiguous_agreements": sum(1 for r in rows if r.evidence_agreement == "ambiguous"),
        "per_engine": per_engine,
        "pairwise": pairwise,
        "agreement_by_category": grouped(lambda r: r.rule.category),
        "agreement_by_severity": grouped(lambda r: r.rule.severity),
        "notes": [
            "Agreement means multiple engines reported a corresponding finding; "
            "it does not establish a verified vulnerability.",
            "Accuracy, precision, recall and false-positive rate are NOT reported: "
            "they require independently labelled ground truth.",
            "Undefined metrics are reported as null/undefined, never as zero.",
        ],
    }
