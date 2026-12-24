"""Risk Engine: EPSS, SSVC, LEV, DREAD and CVSS per finding.

Runs after the three static engines and BEFORE correlation and report
generation. All values are deterministic local estimates derived from
the rule catalog (severity, category, CWE, detector confidence).
AMASA has no CVE feed and no trained model, so EPSS/LEV here are
labelled estimates in the spirit of those systems, not official
FIRST.org EPSS scores or NIST LEV values for a specific CVE.
"""
from __future__ import annotations

import math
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


def _finding_risk(rule, confidence: float) -> dict:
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

    return {
        "rule_id": rule.rule_id, "title": rule.title,
        "category": rule.category, "severity": rule.severity,
        "cwe": rule.cwe,
        "cvss_score": cvss, "cvss_vector": _CVSS_VECTOR.get(
            rule.category, _CVSS_VECTOR["CODE"]),
        "epss_estimate": epss, "lev_estimate": lev,
        "dread": dread,
        "ssvc": {"exploitation": exploitation, "exposure": exposure,
                 "automatable": automatable, "technical_impact": impact,
                 "action": action},
        "composite_risk": composite,
    }


def compute_risk(job: Job) -> dict:
    """Risk for every unique FOUND rule; deterministic for a given job."""
    from .catalog import get_catalog
    catalog = {rule.rule_id: rule for rule in get_catalog()}
    best: dict[str, tuple] = {}
    for r in job.results:
        if r.status is not ResultStatus.FOUND or r.rule_id not in catalog:
            continue
        conf = r.confidence if r.confidence is not None else 0.6
        if r.rule_id not in best or conf > best[r.rule_id][1]:
            best[r.rule_id] = (catalog[r.rule_id], conf)
    findings = sorted(
        (_finding_risk(rule, conf) for rule, conf in best.values()),
        key=lambda f: -f["composite_risk"])
    actions = Counter(f["ssvc"]["action"] for f in findings)
    top = findings[0]["composite_risk"] if findings else 0.0
    mean = (round(sum(f["composite_risk"] for f in findings) / len(findings), 1)
            if findings else 0.0)
    return {
        "engine": "AMASA Risk Engine v1.0",
        "position": "after static engines, before correlation and reports",
        "note": ("EPSS/LEV are deterministic local estimates (no CVE feed, "
                 "no trained model); CVSS vectors are catalog-derived "
                 "estimates; SSVC follows the CMU SEI/CISA decision tree; "
                 "DREAD is the classic 5-factor rating."),
        "findings_scored": len(findings),
        "job_risk_score": round(0.6 * top + 0.4 * mean, 1) if findings else 0.0,
        "max_composite_risk": top,
        "mean_composite_risk": mean,
        "ssvc_actions": {a: actions.get(a, 0) for a in ("Act", "Attend", "Track")},
        "max_epss_estimate": max((f["epss_estimate"] for f in findings), default=0.0),
        "max_cvss": max((f["cvss_score"] for f in findings), default=0.0),
        "findings": findings,
    }
