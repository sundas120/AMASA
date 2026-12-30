"""Risk Engine: EPSS, SSVC, LEV, DREAD and CVSS per finding.

Runs after the three static engines and BEFORE correlation and report
generation. All values are deterministic local estimates derived from
the rule catalog (severity, category, CWE, detector confidence).
AMASA has no CVE feed and no trained model, so EPSS/LEV here are
labelled estimates in the spirit of those systems, not official
FIRST.org EPSS scores or NIST LEV values for a specific CVE. The
official fields (``epss_official`` / ``lev_official`` / ``kev``) stay
None (N/A) unless verified CVE data is supplied via ``cve_data``.

Scores:
- ``amasa_index`` (dual-catalog v2 spec):
  ``round(70 * (cvss / 10) + 30 * B, 1)`` where B is business
  criticality in [0, 1]. None when CVSS or B is unknown.
- ``composite_risk``: kept for backward compatibility; it is an
  internal experimental index, not official/calibrated.
"""
from __future__ import annotations

import math
import re
from collections import Counter

from .models import Job, ResultStatus

# Category base exploitation propensity (deterministic, documented).
_CATEGORY_BASE = {
    "NETWORK": 0.55, "AUTH": 0.50, "CODE": 0.48, "PLATFORM": 0.45,
    "CRYPTO": 0.38, "STORAGE": 0.34, "PRIVACY": 0.30, "RESILIENCE": 0.26,
}
_SEVERITY_WEIGHT = {"CRITICAL": 1.0, "HIGH": 0.8, "MEDIUM": 0.55,
                    "LOW": 0.3, "INFO": 0.12}
# CVSS v3.1 base-score anchor per catalog severity.
_CVSS_ANCHOR = {"CRITICAL": 9.3, "HIGH": 7.8, "MEDIUM": 5.6,
                "LOW": 3.1, "INFO": 0.5}
_CVSS_VECTOR = {
    "NETWORK": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "AUTH": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
    "CODE": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
    "PLATFORM": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
    "CRYPTO": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "STORAGE": "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "PRIVACY": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "RESILIENCE": "CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
}


def _clamp(x: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return max(lo, min(hi, x))


COMPOSITE_LABEL = "internal experimental index, not official/calibrated"

# Rules that fired on >90% of the 998 official F-Droid APKs in the
# Open1000 run (plus CODE-004, CRITICAL on 10/10 mature apps). A pattern
# that fires on almost every app is mostly noise floor: it still gets
# listed, but it must not by itself push a mature app (WhatsApp,
# Facebook) to a misleading "high risk" headline. Downweighted in the
# adjusted (analyst-triage) score unless >=2 engines corroborate it.
NOISE_FLOOR_RULES = frozenset({
    "AMASA-AUTH-004", "AMASA-AUTH-007", "AMASA-CODE-004",
    "AMASA-NETWORK-003", "AMASA-PLATFORM-014",
    "AMASA-RESILIENCE-001", "AMASA-RESILIENCE-002",
    "AMASA-RESILIENCE-003", "AMASA-RESILIENCE-005",
    "AMASA-RESILIENCE-008", "AMASA-STORAGE-014",
})
_HEALTH_WEIGHT = {"CRITICAL": 8, "HIGH": 4, "MEDIUM": 2, "LOW": 1, "INFO": 0}

# Health calibration (2026-12-28). The old formula divided the penalty by
# the sum over all 110 catalog rules (406), a maximum no real app reaches
# (observed: 1-22 findings/APK across 248 retested APKs), so every app
# scored 93-99 and the number separated nothing. Health is now a
# saturating function of the penalty alone, anchored on the observed
# distribution: penalty 0 -> 100, 10 -> 80, 20 -> 67, 40 -> 50, 80 -> 33.
# Each extra finding still lowers health, with diminishing effect, and
# health can never go below 0. It remains a pattern-triage indicator,
# not proof that an app is safe or vulnerable.
_HEALTH_REFERENCE_PENALTY = 40.0


def health_score(penalty: float) -> int:
    """0-100 health from a severity penalty (see calibration note above)."""
    if penalty <= 0:
        return 100
    return max(0, min(100, round(
        100 / (1 + penalty / _HEALTH_REFERENCE_PENALTY))))


_QUALITY_WEIGHT = {"strong": 1.0, "weak": 0.6, "useless": 0.25}


def triage_weight(confidence: float, engines_found: int, noise_floor: bool,
                  detector_quality: str = "strong") -> float:
    """Confidence/agreement/noise weight in (0, 1.1] for adjusted risk.

    Lower-confidence findings (absence detectors emit 0.55/0.45/0.3 by
    quality; weak presence detectors 0.5/0.3) count less than strong
    presence findings (0.8); a single-engine pattern counts less than one two or
    three engines agree on; a known noise-floor rule counts much less
    unless corroborated by >=2 engines.
    """
    conf_w = math.sqrt(max(0.0, min(1.0, confidence)))
    agreement_w = {0: 0.8, 1: 0.8, 2: 1.0}.get(engines_found, 1.1)
    if noise_floor:
        noise_w = 0.75 if engines_found >= 2 else 0.35
    else:
        noise_w = 1.0
    quality_w = _QUALITY_WEIGHT.get(detector_quality, 0.6)
    return round(conf_w * agreement_w * noise_w * quality_w, 4)

AMASA_INDEX_FORMULA = "AMASA Index = round(70*(CVSS/10) + 30*B, 1), B = business criticality in [0,1]"

# Default business-criticality rubric (B). Deterministic and documented so
# it can be audited/overridden: category base reflects how directly the
# category touches identity, money, secrets or remote attackers; severity
# adjusts for blast radius. Callers may override B per job or per rule via
# compute_risk(..., business_criticality=...) / job.business_criticality.
_BUSINESS_BASE = {
    "AUTH": 0.85, "NETWORK": 0.80, "STORAGE": 0.75, "CRYPTO": 0.75,
    "PRIVACY": 0.70, "CODE": 0.70, "PLATFORM": 0.65, "RESILIENCE": 0.45,
}
_BUSINESS_SEVERITY_ADJ = {"CRITICAL": 0.10, "HIGH": 0.05, "MEDIUM": 0.0,
                          "LOW": -0.10, "INFO": -0.20}
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)


def amasa_index(cvss, business_criticality):
    """AMASA Index 0-100, or None (N/A) if CVSS or B is unknown."""
    if cvss is None or business_criticality is None:
        return None
    if not 0.0 <= float(cvss) <= 10.0:
        raise ValueError(f"cvss must be in [0, 10], got {cvss!r}")
    if not 0.0 <= float(business_criticality) <= 1.0:
        raise ValueError(
            f"business_criticality must be in [0, 1], got {business_criticality!r}")
    return round(70 * (float(cvss) / 10) + 30 * float(business_criticality), 1)


def default_business_criticality(category: str, severity: str) -> tuple[float, str]:
    base = _BUSINESS_BASE.get(category, 0.60)
    adj = _BUSINESS_SEVERITY_ADJ.get(severity, 0.0)
    value = round(_clamp(base + adj), 2)
    rationale = (f"default rubric: category {category} base {base:.2f} "
                 f"+ severity {severity} adjustment {adj:+.2f} = {value:.2f}")
    return value, rationale


def _resolve_business_criticality(rule, override):
    """override: None | float (job-wide) | dict rule_id -> float|None."""
    if isinstance(override, dict):
        if rule.rule_id in override:
            value = override[rule.rule_id]
            if value is None:
                return None, "business criticality explicitly unknown (N/A)"
            return float(value), "caller-supplied per-rule business criticality"
    elif override is not None:
        return float(override), "caller-supplied job-wide business criticality"
    return default_business_criticality(rule.category, rule.severity)


def _official_cve_fields(rule_id: str, cve_data) -> dict:
    """Official EPSS/LEV/KEV only from verified CVE input; else all None.

    cve_data maps rule_id -> {"cve_id": "CVE-YYYY-NNNN", "verified": True,
    "epss_official": float, "lev_official": float, "kev": bool}.
    Unverified or malformed entries are ignored (stay N/A), never guessed.
    """
    fields = {"cve_id": None, "epss_official": None,
              "lev_official": None, "kev": None}
    entry = (cve_data or {}).get(rule_id)
    if not isinstance(entry, dict) or entry.get("verified") is not True:
        return fields
    cve_id = str(entry.get("cve_id") or "")
    if not _CVE_RE.match(cve_id):
        return fields
    fields["cve_id"] = cve_id.upper()
    for name in ("epss_official", "lev_official"):
        value = entry.get(name)
        if isinstance(value, (int, float)) and 0.0 <= float(value) <= 1.0:
            fields[name] = float(value)
    if isinstance(entry.get("kev"), bool):
        fields["kev"] = entry["kev"]
    return fields


def _finding_risk(rule, confidence: float, business_criticality=None,
                  cve_data=None) -> dict:
    sev_w = _SEVERITY_WEIGHT[rule.severity]
    base = _CATEGORY_BASE.get(rule.category, 0.4)

    # CVSS: severity anchor nudged by category exploitability.
    cvss = round(max(0.0, min(10.0,
                 _CVSS_ANCHOR[rule.severity] + (base - 0.4) * 1.2)), 1)

    # EPSS estimate: probability of exploitation in next 30 days.
    # Logistic over severity, category base rate and confidence.
    z = -2.6 + 2.4 * sev_w + 1.8 * base + 0.9 * confidence
    epss = round(_clamp(1 / (1 + math.exp(-z))), 4)

    # LEV estimate: probable exploitation given repeated signals;
    # sits between the EPSS point estimate and confirmed exploitation.
    lev = round(_clamp(1 - (1 - epss) ** (1 + 2 * sev_w)), 4)

    # DREAD (1-10 each): Damage, Reproducibility, Exploitability,
    # Affected users, Discoverability.
    dread = {
        "damage": round(2 + 8 * sev_w, 1),
        "reproducibility": round(3 + 6 * confidence, 1),
        "exploitability": round(2 + 8 * base, 1),
        "affected_users": round(3 + 6 * sev_w, 1),
        "discoverability": round(4 + 5 * base, 1),
    }
    dread["average"] = round(sum(dread.values()) / 5, 2)

    # SSVC decision tree (CMU SEI / CISA style):
    # exploitation x exposure x automatable x technical impact.
    exploitation = ("active" if epss >= 0.5 else
                    "poc" if epss >= 0.2 else "none")
    exposure = "open" if rule.category in ("NETWORK", "AUTH", "PRIVACY") \
        else "controlled"
    automatable = "yes" if base >= 0.45 else "no"
    impact = "total" if rule.severity in ("CRITICAL", "HIGH") else "partial"
    if exploitation == "active" and impact == "total":
        action = "Act"
    elif exploitation in ("active", "poc") and exposure == "open":
        action = "Act" if impact == "total" else "Attend"
    elif exploitation == "poc" or (exposure == "open" and impact == "total"):
        action = "Attend"
    else:
        action = "Track"

    # Composite risk 0-100 for ranking.
    composite = round(100 * _clamp(
        0.35 * (cvss / 10) + 0.25 * epss + 0.15 * lev
        + 0.15 * (dread["average"] / 10)
        + 0.10 * {"Act": 1.0, "Attend": 0.6, "Track": 0.25}[action]), 1)

    b_value, b_rationale = _resolve_business_criticality(
        rule, business_criticality)
    return {
        "rule_id": rule.rule_id, "title": rule.title,
        "category": rule.category, "severity": rule.severity,
        "cwe": rule.cwe,
        "cvss_score": cvss, "cvss_vector": _CVSS_VECTOR.get(
            rule.category, _CVSS_VECTOR["CODE"]),
        "epss_estimate": epss, "lev_estimate": lev,
        **_official_cve_fields(rule.rule_id, cve_data),
        "dread": dread,
        "ssvc": {"exploitation": exploitation, "exposure": exposure,
                 "automatable": automatable, "technical_impact": impact,
                 "action": action},
        "business_criticality": b_value,
        "business_criticality_rationale": b_rationale,
        "amasa_index": amasa_index(cvss, b_value),
        "composite_risk": composite,
        "composite_label": COMPOSITE_LABEL,
    }


def _is_absence_record(result) -> bool:
    """True if a FOUND record is a missing-control (absence) finding.

    Derived from the evidence itself -- ``kind="inferred"`` and/or the
    ``control-not-observed`` marker the engines emit -- never from
    confidence alone: weak/useless *presence* detectors also carry
    confidence 0.5/0.3, and labelling those "inferred absence" was
    wrong (audit 2026-12-30).
    """
    evidence = list(getattr(result, "evidence", None) or [])
    if not evidence:
        return False
    return all(
        getattr(ev, "kind", "") == "inferred"
        or "control-not-observed" in str(getattr(ev, "reference", "") or "")
        or "control-not-observed" in str(getattr(ev, "location", "") or "")
        for ev in evidence)


def _safe_confidence(value) -> float:
    if value is None or isinstance(value, bool):
        return 0.6
    try:
        conf = float(value)
    except (TypeError, ValueError):
        return 0.6
    if conf != conf or conf in (float("inf"), float("-inf")):
        return 0.6
    return max(0.0, min(1.0, conf))


def compute_risk(job: Job, business_criticality=None, cve_data=None) -> dict:
    """Risk for every unique FOUND rule; deterministic for a given job.

    business_criticality: None (documented default rubric, or
    ``job.business_criticality`` if the job carries one), a float in
    [0, 1] applied job-wide, or a dict rule_id -> float|None
    (None = unknown, so that finding's AMASA Index is N/A).
    cve_data: optional verified CVE data per rule_id; without it the
    official EPSS/LEV/KEV fields are None (N/A).
    """
    from .catalog import get_catalog
    if business_criticality is None:
        business_criticality = getattr(job, "business_criticality", None)
    catalog = {rule.rule_id: rule for rule in get_catalog()}
    best: dict[str, tuple] = {}
    engines_by_rule: dict[str, set] = {}
    # A rule is an inferred absence only if every FOUND record for it
    # is absence evidence; one observed record makes it observed.
    absence_by_rule: dict[str, bool] = {}
    for r in job.results:
        if r.status is not ResultStatus.FOUND or r.rule_id not in catalog:
            continue
        conf = _safe_confidence(r.confidence)
        engines_by_rule.setdefault(r.rule_id, set()).add(r.engine)
        absence_by_rule[r.rule_id] = (
            absence_by_rule.get(r.rule_id, True) and _is_absence_record(r))
        if r.rule_id not in best or conf > best[r.rule_id][1]:
            best[r.rule_id] = (catalog[r.rule_id], conf)
    findings = []
    for rule, conf in best.values():
        f = _finding_risk(rule, conf, business_criticality, cve_data)
        engines_found = len(engines_by_rule.get(rule.rule_id, ()))
        noise = rule.rule_id in NOISE_FLOOR_RULES
        weight = triage_weight(conf, engines_found, noise,
                               rule.detector_quality)
        # SSVC/health alignment (issue 9, 2026-12-28): a hello-world app
        # could show Grade A health and SSVC "Act" at the same time,
        # because SSVC assumed the pattern was verified exploitation.
        # The headline action now requires triage evidence: an
        # uncorroborated / noise-floor / useless-detector pattern is
        # capped at Attend, and a very weak one at Track. The raw
        # tree output stays visible as ssvc_raw_action.
        raw_action = f["ssvc"]["action"]
        if weight < 0.25:
            aligned = "Track" if raw_action != "Track" else raw_action
        elif weight < 0.55 and raw_action == "Act":
            aligned = "Attend"
        else:
            aligned = raw_action
        f["ssvc"] = {**f["ssvc"], "action": aligned,
                     "raw_action": raw_action,
                     "alignment": (
                         "capped by triage weight "
                         f"{weight} (uncorroborated/noise pattern is not "
                         "verified exploitation)"
                         if aligned != raw_action else
                         "triage weight supports the SSVC tree action")}
        inferred_absence = bool(absence_by_rule.get(rule.rule_id, False))
        f.update({
            "confidence": conf,
            "inferred_absence": inferred_absence,
            "engines_found": engines_found,
            "agreement": ("AGREEMENT_3" if engines_found >= 3 else
                          "AGREEMENT_2" if engines_found == 2 else
                          "SINGLE_ENGINE"),
            "noise_floor_rule": noise,
            "detector_quality": rule.detector_quality,
            "triage_weight": weight,
            "adjusted_risk": round(f["composite_risk"] * weight, 1),
            "triage_label": (
                "useless detector (fires on almost every app), informational only"
                if rule.detector_quality == "useless" else
                "noise-floor pattern, verify before counting"
                if noise and engines_found < 2 else
                "inferred absence, verify" if inferred_absence else
                "single-engine pattern, verify" if engines_found < 2 else
                "corroborated by multiple engines"),
        })
        findings.append(f)
    findings.sort(key=lambda f: -f["composite_risk"])
    actions = Counter(f["ssvc"]["action"] for f in findings)
    top = findings[0]["composite_risk"] if findings else 0.0
    mean = (round(sum(f["composite_risk"] for f in findings) / len(findings), 1)
            if findings else 0.0)
    indices = [f["amasa_index"] for f in findings if f["amasa_index"] is not None]
    adj_top = max((f["adjusted_risk"] for f in findings), default=0.0)
    adj_mean = (round(sum(f["adjusted_risk"] for f in findings) / len(findings), 1)
                if findings else 0.0)
    raw_penalty = sum(_HEALTH_WEIGHT[f["severity"]] for f in findings)
    adj_penalty = sum(_HEALTH_WEIGHT[f["severity"]] * f["triage_weight"]
                      for f in findings)
    raw_health = health_score(raw_penalty)
    adj_health = health_score(adj_penalty)
    return {
        "engine": "AMASA Risk Engine v1.0",
        "position": "after static engines, before correlation and reports",
        "note": ("EPSS/LEV are deterministic local estimates (no CVE feed, "
                 "no trained model); official EPSS/LEV/KEV are N/A unless "
                 "verified CVE data is supplied. CVSS vectors are "
                 "catalog-derived estimates; SSVC follows the CMU SEI/CISA "
                 "decision tree; DREAD is the classic 5-factor rating. "
                 f"composite_risk is an {COMPOSITE_LABEL}."),
        "amasa_index_formula": AMASA_INDEX_FORMULA,
        "composite_label": COMPOSITE_LABEL,
        "findings_scored": len(findings),
        "job_risk_score": round(0.6 * top + 0.4 * mean, 1) if findings else 0.0,
        "raw_pattern_risk": round(0.6 * top + 0.4 * mean, 1) if findings else 0.0,
        "adjusted_risk_score": (round(0.6 * adj_top + 0.4 * adj_mean, 1)
                                if findings else 0.0),
        "max_adjusted_risk": adj_top,
        "mean_adjusted_risk": adj_mean,
        "raw_pattern_health": raw_health,
        "adjusted_health": adj_health,
        "noise_floor_findings": sum(1 for f in findings if f["noise_floor_rule"]),
        "scoring_explanation": (
            "Raw pattern risk counts every pattern match at full weight. "
            "Adjusted risk (analyst triage) downweights low-confidence "
            "findings (inferred-absence evidence is identified by its "
            "evidence kind, not by confidence alone), single-engine "
            "patterns, and known "
            "noise-floor rules that fire on >90% of real apps, unless "
            "multiple engines corroborate them. Adjusted is the headline "
            "number; neither number proves a confirmed vulnerability. "
            "Health (overall penalty) and SSVC (per-finding urgency if "
            "verified) measure different things; the headline SSVC action "
            "is capped by triage weight so a Grade-A app cannot headline "
            "'Act' on an uncorroborated pattern (raw tree action kept as "
            "ssvc.raw_action). "
            "Health is a saturating function of the severity penalty "
            "(penalty 0=100, 10=80, 20=67, 40=50), calibrated on 248 "
            "retested APKs; the old all-110-rules denominator put every "
            "app at 93-99. "
            "Roman Urdu: raw number har pattern ko pura gin-ta hai, "
            "adjusted number noise kam karke asal triage priority dikhata hai."),

        "max_composite_risk": top,
        "mean_composite_risk": mean,
        "max_amasa_index": max(indices) if indices else None,
        "mean_amasa_index": (round(sum(indices) / len(indices), 1)
                             if indices else None),
        "ssvc_actions": {a: actions.get(a, 0) for a in ("Act", "Attend", "Track")},
        "max_epss_estimate": max((f["epss_estimate"] for f in findings), default=0.0),
        "max_cvss": max((f["cvss_score"] for f in findings), default=0.0),
        "findings": findings,
    }
