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
- NO_FINDING requires a completed NOT_FOUND from every applicable
  engine; any NOT_EVALUATED / ENGINE_ERROR / INCONCLUSIVE / missing
  record makes the rule INSUFFICIENT_DATA, not clean.
- Undefined metrics return None (rendered "undefined"), never zero.
- No accuracy/precision/recall/false-positive rate is reported here:
  that requires independently labelled ground truth (see evaluation.py).
"""
from __future__ import annotations

import itertools
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace
from typing import Optional

from .catalog import get_catalog
from .models import ENGINES, AgreementClass, EngineResult, Job, ResultStatus, Rule

_COMPLETED = (ResultStatus.FOUND, ResultStatus.NOT_FOUND)

# Canonical evidence key for absence (missing-control) findings.  Each
# engine reports these against its own artifact root
# ("jadx_artifacts:control-not-observed", a temp path, ...), so without
# canonicalisation the same absence finding could never evidence-match
# across engines and always looked "ambiguous".
_ABSENCE_LOCATION = "absence:control-not-observed"

# Engine artifact-tree prefixes that are not part of the app path:
# JADX writes sources/com/foo/Bar.java, Apktool smali/com/foo/Bar.smali
# (smali_classes2/... for multidex), the DEX-string tree writes flat
# classes.dex.strings.txt files.  Stripping only these known prefixes
# lets the same class match across engines while keeping the rest of
# the path, so com/a/Utils and org/b/Utils do NOT collide on basename.
_LOCATION_PREFIXES = (
    "sources/", "resources/", "smali/", "jadx_artifacts/",
    "apktool_artifacts/", "androguard_artifacts/", "synthetic/",
)
_LOCATION_EXTENSIONS = (
    ".strings.txt", ".dex", ".arsc", ".java", ".kt", ".kts", ".smali",
    ".xml", ".txt", ".json", ".properties",
)


def _normalise_location(loc: str) -> str:
    """Normalise an evidence location for cross-engine comparison.

    - ``classes.dex.strings.txt`` / ``classes2.dex`` -> ``classes`` /
      ``classes2`` (DEX-string tree vs raw dex name the same artifact);
      likewise ``AndroidManifest.xml.strings.txt`` -> ``androidmanifest``
      matching Apktool's ``AndroidManifest.xml``.
    - Absence markers canonicalise to one token (see above).
    - Known engine prefixes are stripped but the remaining path is
      kept whole (basename-collision guard): only the same package
      path matches, a shared class/file basename alone does not.
    """
    loc = str(loc or "").strip().lower().replace("\\", "/")
    if "control-not-observed" in loc:
        return _ABSENCE_LOCATION
    loc = re.sub(r":\d+$", "", loc)                 # drop line number
    loc = loc.strip("/")
    # DEX-string tree flattens paths with "__" (assets__config.json.txt).
    loc = loc.replace("__", "/")
    # Dotted class name (com.foo.Bar) -> path form (com/foo/bar).
    if "/" not in loc and re.fullmatch(r"[a-z_$][\w$]*(\.[a-z_$][\w$]*)+", loc) \
            and not loc.endswith(_LOCATION_EXTENSIONS):
        loc = loc.replace(".", "/")
    changed = True
    while changed:
        changed = False
        for prefix in _LOCATION_PREFIXES:
            if loc.startswith(prefix):
                loc = loc[len(prefix):]
                changed = True
        # smali_classes2/com/foo/Bar, jadx/... style roots.
        stripped = re.sub(r"^(smali_classes\d+|jadx|apktool|androguard)/",
                          "", loc)
        if stripped != loc:
            loc, changed = stripped, True
        # Absolute/temp artifact roots: .../<engine>_artifacts/<path>
        stripped = re.sub(r"^.*/(?:jadx|apktool|androguard)_artifacts/",
                          "", loc)
        if stripped != loc:
            loc, changed = stripped, True
    for ext in _LOCATION_EXTENSIONS:
        if loc.endswith(ext):
            loc = loc[: -len(ext)]
            break
    # A second extension can remain (classes.dex.strings.txt is handled
    # above as one suffix; resources.arsc.txt -> resources).
    for ext in _LOCATION_EXTENSIONS:
        if loc.endswith(ext):
            loc = loc[: -len(ext)]
            break
    return loc.strip("/")


def _evidence_location_key(evidence) -> str:
    """Comparison key for one evidence item (absence-aware)."""
    reference = str(getattr(evidence, "reference", "") or "")
    location = str(getattr(evidence, "location", "") or "")
    if "control-not-observed" in reference or \
            "control-not-observed" in location:
        return _ABSENCE_LOCATION
    if getattr(evidence, "kind", "") == "inferred" and not location:
        return _ABSENCE_LOCATION
    return _normalise_location(location or reference)


# Duplicate (engine, rule) records must never silently last-win: an
# imported duplicate NOT_FOUND could otherwise hide a FOUND depending
# on record order.  Job.from_dict rejects duplicates at the import
# boundary; internally-constructed jobs are merged deterministically
# and conservatively here (FOUND evidence is never hidden, an
# incomplete record prevents a clean NOT_FOUND claim).
_STATUS_PRIORITY = {
    ResultStatus.FOUND: 5,
    ResultStatus.ENGINE_ERROR: 4,
    ResultStatus.INCONCLUSIVE: 3,
    ResultStatus.NOT_EVALUATED: 2,
    ResultStatus.NOT_FOUND: 1,
    ResultStatus.NOT_APPLICABLE: 0,
}


def _merge_duplicates(records: list[EngineResult]) -> EngineResult:
    if len(records) == 1:
        return records[0]
    ordered = sorted(
        records,
        key=lambda r: (-_STATUS_PRIORITY[r.status], r.status.value,
                       r.timestamp,
                       tuple(sorted(e.reference for e in r.evidence))))
    status = ordered[0].status
    evidence_by_key = {}
    for rec in records:
        for ev in rec.evidence:
            evidence_by_key[(ev.reference, ev.location, ev.kind)] = ev
    evidence = [evidence_by_key[k] for k in sorted(evidence_by_key)][:50]
    confidences = [r.confidence for r in records
                   if isinstance(r.confidence, (int, float))
                   and not isinstance(r.confidence, bool)]
    errors = sorted({r.error for r in records if r.error})
    explanations = sorted({r.explanation for r in records if r.explanation})
    return replace(
        ordered[0], status=status, evidence=evidence,
        confidence=max(confidences) if confidences else None,
        error="; ".join(errors), explanation="; ".join(explanations))


def _index_results(results) -> tuple[dict[tuple[str, str], EngineResult],
                                      set[tuple[str, str]]]:
    """(engine, rule_id) -> record, merging duplicates deterministically.

    Returns the index plus the set of keys that had duplicates, so
    callers can surface the anomaly instead of hiding it.
    """
    grouped: dict[tuple[str, str], list[EngineResult]] = defaultdict(list)
    for rec in results:
        grouped[(rec.engine, rec.rule_id)].append(rec)
    index = {key: _merge_duplicates(recs) for key, recs in grouped.items()}
    duplicates = {key for key, recs in grouped.items() if len(recs) > 1}
    return index, duplicates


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
    by_key, duplicate_keys = _index_results(job.results)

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
            if (engine, rule.rule_id) in duplicate_keys:
                limitations.append(
                    f"{engine}: duplicate result records for this rule "
                    "were merged deterministically (FOUND/incomplete "
                    "records are never hidden by a later duplicate)")
            if rec.evidence:
                evidence_refs[engine] = [e.reference for e in rec.evidence]
                found_locations[engine] = {
                    key for key in (_evidence_location_key(e)
                                    for e in rec.evidence) if key}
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
        elif applicable and len(completed) == len(applicable):
            # NO_FINDING is a clean bill for the rule: it requires a
            # completed NOT_FOUND from EVERY applicable engine.  One
            # completed engine plus NOT_EVALUATED / ENGINE_ERROR /
            # missing records elsewhere is insufficient data, never
            # "no finding" (audit 2026-12-30).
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
