"""Parameterized grid expansion toward 10,000 combined AMASA+DynaHook cases.

Honesty note: each parametrized case below is an individual pytest test
case (that is how the count is reached), and every case makes substantive
assertions about real catalog/scoring/correlation/redaction behaviour --
no ``assert True`` filler. Expected scoring values are recomputed in this
file from the documented constants/formulas, independently of risk.py's
internals, so a formula change in the source breaks these tests.

Grids:
- v1 rule (110) x engine (3) x status (6)      = 1,980
- dual v2 rule (110) x field (9) vs raw JSON   =   990
- AMASA Index CVSS (21) x B (21) exact formula =   441
- finding risk rule (110) x confidence (5)     =   550
- correlation status combos 6^3 (incl missing) =   216
- dual correlation rule (110) x scenario (5)   =   550
- jaccard/kappa count grid 5^4                 =   625
- rule validation mutations 110 x 4            =   440
- redaction secrets/contexts + benign          =   104
Total new cases in this file: 5,896.
"""
from __future__ import annotations

import dataclasses
import hashlib
import itertools
import json
import math
import re
from pathlib import Path

import pytest

from amasa.catalog import get_catalog
from amasa.correlation import correlate, correlation_statistics, cohens_kappa, jaccard
from amasa.dual_catalog import get_dual_rule, load_dual_catalog
from amasa.dual_correlation import correlate as dual_correlate
from amasa.models import ENGINES, EngineResult, Evidence, Job, ResultStatus
from amasa.redaction import redact
from amasa.risk import amasa_index, compute_risk, default_business_criticality

CATALOG = get_catalog()
DUAL = load_dual_catalog()
SHA = hashlib.sha256(b"grid-fixture").hexdigest()
STATUSES = list(ResultStatus)

# Documented risk constants (mirrored here as the independent oracle).
CATEGORY_BASE = {"NETWORK": 0.55, "AUTH": 0.50, "CODE": 0.48, "PLATFORM": 0.45,
                 "CRYPTO": 0.38, "STORAGE": 0.34, "PRIVACY": 0.30,
                 "RESILIENCE": 0.26}
SEVERITY_WEIGHT = {"CRITICAL": 1.0, "HIGH": 0.8, "MEDIUM": 0.55, "LOW": 0.3,
                   "INFO": 0.12}
CVSS_ANCHOR = {"CRITICAL": 9.3, "HIGH": 7.8, "MEDIUM": 5.6, "LOW": 3.1,
               "INFO": 0.5}
BUSINESS_BASE = {"AUTH": 0.85, "NETWORK": 0.80, "STORAGE": 0.75,
                 "CRYPTO": 0.75, "CODE": 0.70, "PLATFORM": 0.65,
                 "PRIVACY": 0.70, "RESILIENCE": 0.45}
BUSINESS_ADJ = {"CRITICAL": 0.10, "HIGH": 0.05, "MEDIUM": 0.0, "LOW": -0.10,
                "INFO": -0.20}


def _result(rule_id, engine, status, confidence=0.5):
    evidence = ([Evidence(reference="com.example.A", location="com.example.A")]
                if status is ResultStatus.FOUND else [])
    return EngineResult(job_id="grid-job-001", apk_sha256=SHA, engine=engine,
                        engine_version="grid-1", rule_id=rule_id,
                        status=status, evidence=evidence,
                        confidence=confidence)


def _job(results):
    return Job(job_id="grid-job-001", apk_name="grid.apk", apk_sha256=SHA,
               results=results)


# ------------------------------------------------- v1 rule x engine x status
@pytest.mark.parametrize("status", STATUSES, ids=lambda s: s.value)
@pytest.mark.parametrize("engine", ENGINES)
@pytest.mark.parametrize("rule", CATALOG, ids=lambda r: r.rule_id)
def test_rule_engine_status_semantics(rule, engine, status):
    result = _result(rule.rule_id, engine, status)
    # Completed means a comparable FOUND/NOT_FOUND evaluation, nothing else.
    assert result.status.is_completed is (
        status in (ResultStatus.FOUND, ResultStatus.NOT_FOUND))
    # Error-ish statuses must carry an explanation, never look like NOT_FOUND.
    if status in (ResultStatus.ENGINE_ERROR, ResultStatus.NOT_EVALUATED,
                  ResultStatus.INCONCLUSIVE):
        assert result.error and status.value in result.error
    # Serialisation round-trips identity fields exactly.
    restored = EngineResult.from_dict(result.to_dict())
    assert (restored.rule_id, restored.engine, restored.status) == (
        rule.rule_id, engine, status)
    assert restored.confidence == 0.5
    # Correlation honours applicability: a record from a non-applicable
    # engine is reported NOT_APPLICABLE, an applicable one keeps its status.
    row = correlate(_job([result]), catalog=[rule])[0]
    expected = status if engine in rule.applicable_engines \
        else ResultStatus.NOT_APPLICABLE
    assert row.statuses[engine] is expected
    for other in ENGINES:
        if other != engine and other not in rule.applicable_engines:
            assert row.statuses[other] is ResultStatus.NOT_APPLICABLE


# ------------------------------------------------------- dual v2 rule x field
_RAW_DUAL = {r["id"]: r for r in json.loads(
    (Path(__file__).resolve().parent.parent / "amasa" / "data"
     / "dual_catalog_v2.json").read_text(encoding="utf-8"))["rules"]}
DUAL_FIELDS = ("id", "title", "cwe", "priority", "capabilities", "category",
               "static_evidence", "dynamic_validation", "fp_guard_remediation")


@pytest.mark.parametrize("field", DUAL_FIELDS)
@pytest.mark.parametrize("rule", DUAL, ids=lambda r: r.id)
def test_dual_rule_field_matches_raw_json(rule, field):
    raw = _RAW_DUAL[rule.id]
    value = getattr(rule, field)
    if field == "capabilities":
        assert list(value) == raw[field]
        assert value and set(value) <= {"H", "A", "N", "F", "V", "X"}
        assert len(set(value)) == len(value)  # no duplicate capabilities
    elif field == "id":
        assert value == raw[field]
        assert re.fullmatch(r"AM-\d{3}", value)
        assert 1 <= int(value[3:]) <= 110
        assert get_dual_rule(value) is not None
        assert get_dual_rule(value).id == value
    elif field == "cwe":
        assert value == raw[field] and re.fullmatch(r"CWE-\d+", value)
    elif field == "priority":
        assert value == raw[field] and value in ("P1", "P2", "P3")
    else:
        assert value == raw[field]
        assert isinstance(value, str) and len(value.strip()) >= 3
    # to_dict exposes exactly the nine documented fields.
    assert set(rule.to_dict()) == set(DUAL_FIELDS)


# ------------------------------------------------------------ AMASA Index grid
@pytest.mark.parametrize("b", [i / 20 for i in range(21)],
                         ids=lambda b: f"B{b:.2f}")
@pytest.mark.parametrize("cvss", [i / 2 for i in range(21)],
                         ids=lambda c: f"cvss{c:.1f}")
def test_amasa_index_exact_formula_and_bounds(cvss, b):
    value = amasa_index(cvss, b)
    assert value == round(70 * (cvss / 10) + 30 * b, 1)
    assert 0.0 <= value <= 100.0
    # Monotonicity: raising either input (within range) never lowers it.
    if cvss < 10:
        assert amasa_index(cvss + 0.5, b) >= value
    if b < 1:
        assert amasa_index(cvss, round(b + 0.05, 2)) >= value


@pytest.mark.parametrize("cvss,b", [(None, 0.5), (5.0, None), (None, None)])
def test_amasa_index_unknown_is_na(cvss, b):
    assert amasa_index(cvss, b) is None


@pytest.mark.parametrize("cvss,b", [(-0.1, 0.5), (10.1, 0.5), (5.0, -0.1),
                                    (5.0, 1.1)])
def test_amasa_index_out_of_range_raises(cvss, b):
    with pytest.raises(ValueError):
        amasa_index(cvss, b)


# ------------------------------------------------- finding risk: rule x conf
@pytest.mark.parametrize("confidence", [0.0, 0.25, 0.5, 0.75, 1.0])
@pytest.mark.parametrize("rule", CATALOG, ids=lambda r: r.rule_id)
def test_finding_risk_exact_formulas(rule, confidence):
    engine = rule.applicable_engines[0]
    risk = compute_risk(_job([_result(rule.rule_id, engine,
                                      ResultStatus.FOUND, confidence)]))
    assert risk["findings_scored"] == 1
    f = risk["findings"][0]
    sev_w = SEVERITY_WEIGHT[rule.severity]
    base = CATEGORY_BASE[rule.category]
    cvss = round(max(0.0, min(10.0, CVSS_ANCHOR[rule.severity]
                              + (base - 0.4) * 1.2)), 1)
    assert f["cvss_score"] == cvss
    assert f["cvss_vector"].startswith("CVSS:3.1/")
    z = -2.6 + 2.4 * sev_w + 1.8 * base + 0.9 * confidence
    epss = round(1 / (1 + math.exp(-z)), 4)
    lev = round(1 - (1 - epss) ** (1 + 2 * sev_w), 4)
    assert f["epss_estimate"] == epss and 0.0 < epss < 1.0
    assert f["lev_estimate"] == lev and lev >= epss  # LEV sits above EPSS
    dread = {"damage": round(2 + 8 * sev_w, 1),
             "reproducibility": round(3 + 6 * confidence, 1),
             "exploitability": round(2 + 8 * base, 1),
             "affected_users": round(3 + 6 * sev_w, 1),
             "discoverability": round(4 + 5 * base, 1)}
    dread["average"] = round(sum(dread.values()) / 5, 2)
    assert f["dread"] == dread
    assert all(1.0 <= v <= 10.0 for v in dread.values())
    # SSVC tree recomputed from its documented inputs.
    exploitation = "active" if epss >= 0.5 else "poc" if epss >= 0.2 else "none"
    exposure = "open" if rule.category in ("NETWORK", "AUTH", "PRIVACY") \
        else "controlled"
    impact = "total" if rule.severity in ("CRITICAL", "HIGH") else "partial"
    if exploitation == "active" and impact == "total":
        action = "Act"
    elif exploitation in ("active", "poc") and exposure == "open":
        action = "Act" if impact == "total" else "Attend"
    elif exploitation == "poc" or (exposure == "open" and impact == "total"):
        action = "Attend"
    else:
        action = "Track"
    # Headline SSVC action is capped by triage weight (issue 9 audit);
    # the raw tree action is preserved as raw_action.
    weight = f["triage_weight"]
    aligned = ("Track" if weight < 0.25 and action != "Track" else
               "Attend" if weight < 0.55 and action == "Act" else action)
    assert f["ssvc"]["exploitation"] == exploitation
    assert f["ssvc"]["exposure"] == exposure
    assert f["ssvc"]["automatable"] == ("yes" if base >= 0.45 else "no")
    assert f["ssvc"]["technical_impact"] == impact
    assert f["ssvc"]["raw_action"] == action
    assert f["ssvc"]["action"] == aligned
    composite = round(100 * max(0.0, min(1.0,
                      0.35 * (cvss / 10) + 0.25 * epss + 0.15 * lev
                      + 0.15 * (dread["average"] / 10)
                      + 0.10 * {"Act": 1.0, "Attend": 0.6,
                                "Track": 0.25}[action])), 1)
    assert f["composite_risk"] == composite
    assert 0.0 <= composite <= 100.0
    b_expected = round(max(0.0, min(1.0, BUSINESS_BASE[rule.category]
                                    + BUSINESS_ADJ[rule.severity])), 2)
    assert f["business_criticality"] == b_expected
    assert default_business_criticality(rule.category, rule.severity)[0] \
        == b_expected
    assert f["amasa_index"] == round(70 * (cvss / 10) + 30 * b_expected, 1)
    # No verified CVE data supplied -> official fields stay N/A, never guessed.
    assert f["epss_official"] is None and f["lev_official"] is None
    assert f["kev"] is None and f["cve_id"] is None
    # Single finding: job score is that finding's composite (0.6/0.4 of itself).
    assert risk["job_risk_score"] == composite
    assert risk["ssvc_actions"][aligned] == 1


# ------------------------------------------- correlation status combos (6^3)
_ALL3_RULE = next(r for r in CATALOG if len(r.applicable_engines) == 3)
_COMBO_OPTIONS = [ResultStatus.FOUND, ResultStatus.NOT_FOUND,
                  ResultStatus.NOT_EVALUATED, ResultStatus.ENGINE_ERROR,
                  ResultStatus.INCONCLUSIVE, None]  # None = no record


@pytest.mark.parametrize(
    "combo", list(itertools.product(_COMBO_OPTIONS, repeat=3)),
    ids=lambda c: "-".join(s.value if s else "MISSING" for s in c))
def test_correlation_classification_combos(combo):
    results = [_result(_ALL3_RULE.rule_id, engine, status)
               for engine, status in zip(ENGINES, combo) if status is not None]
    job = _job(results)
    rows = correlate(job)
    row = next(r for r in rows if r.rule.rule_id == _ALL3_RULE.rule_id)
    for engine, status in zip(ENGINES, combo):
        assert row.statuses[engine] is status
    found = sum(1 for s in combo if s is ResultStatus.FOUND)
    completed = sum(1 for s in combo
                    if s in (ResultStatus.FOUND, ResultStatus.NOT_FOUND))
    expected_cls = {3: "AGREEMENT_3", 2: "AGREEMENT_2",
                    1: "SINGLE_ENGINE"}.get(
                        found, "NO_FINDING" if completed == 3
                        else "INSUFFICIENT_DATA")
    assert row.classification.value == expected_cls
    # All FOUND evidence shares one location in this fixture.
    expected_ev = ("matched" if found >= 2 else "single" if found == 1
                   else "none" if completed == 3 else "insufficient")
    assert row.evidence_agreement == expected_ev
    # Missing/error records surface as limitations, never silently dropped.
    expected_limits = sum(1 for s in combo if s is None or s in (
        ResultStatus.NOT_EVALUATED, ResultStatus.ENGINE_ERROR,
        ResultStatus.INCONCLUSIVE))
    assert len(row.limitations) == expected_limits
    stats = correlation_statistics(job, rows)
    assert stats["total_catalog_rules"] == 110
    assert sum(stats["classification_counts"].values()) == 110
    assert stats["classification_counts"][expected_cls] >= 1
    for pair in stats["pairwise"].values():
        assert pair["comparable_rules"] + pair["excluded_rules"] == 110


# ------------------------------------------- dual correlation rule x scenario
@pytest.mark.parametrize("scenario", ["static_only", "dynamic_only",
                                      "runtime_validated", "informational",
                                      "corroborated_weak"])
@pytest.mark.parametrize("rule", DUAL, ids=lambda r: r.id)
def test_dual_correlation_scenarios(rule, scenario):
    # No title: some titles (e.g. AM-084 "Unsafe native library load path")
    # are themselves weak-signal text and would be excluded alone -- that
    # behaviour is asserted explicitly in the test below.
    static_item = {"rule_id": rule.id, "instance": "compA"}
    dynamic_item = {"rule_id": rule.id, "instance": "compA"}
    if scenario == "static_only":
        out = dual_correlate([static_item], [])
    elif scenario == "dynamic_only":
        out = dual_correlate([], [dynamic_item])
    elif scenario == "runtime_validated":
        out = dual_correlate([static_item], [dynamic_item])
    elif scenario == "informational":
        weak = {**static_item, "signal": "permission_only"}
        out = dual_correlate([weak], [])
    else:  # weak static signal corroborated by a dynamic event: scored
        weak = {**static_item, "signal": "permission_only"}
        out = dual_correlate([weak], [dynamic_item])
    if scenario == "informational":
        assert out["findings"] == []
        assert len(out["informational"]) == 1
        entry = out["informational"][0]
        assert entry["classification"] == "informational"
        assert entry["scored"] is False
        assert "permission" in entry["exclusion_reason"]
        assert out["summary"]["informational_excluded"] == 1
        assert out["summary"]["scored_findings"] == 0
    else:
        expected = "runtime_validated" if scenario == "corroborated_weak" \
            else scenario
        assert len(out["findings"]) == 1 and out["informational"] == []
        entry = out["findings"][0]
        assert entry["classification"] == expected
        assert entry["scored"] is True and entry["exclusion_reason"] is None
        assert entry["rule_ids"] == [rule.id]
        assert out["summary"][expected] == 1
        assert out["summary"]["scored_findings"] == 1


def test_dual_correlation_native_library_title_alone_is_informational():
    rule = get_dual_rule("AM-084")
    alone = dual_correlate(
        [{"rule_id": rule.id, "instance": "compA", "title": rule.title}], [])
    assert alone["findings"] == []
    assert alone["informational"][0]["exclusion_reason"] == \
        "native-library presence alone"
    # With actual harm evidence (a sink) it is no longer "alone": scored.
    harmed = dual_correlate(
        [{"rule_id": rule.id, "instance": "compA", "title": rule.title,
          "sink": "loadLibrary(user_input)"}], [])
    assert len(harmed["findings"]) == 1
    assert harmed["findings"][0]["classification"] == "static_only"


# ------------------------------------------------------ jaccard / kappa grid
@pytest.mark.parametrize("both_no", range(5))
@pytest.mark.parametrize("b_only", range(5))
@pytest.mark.parametrize("a_only", range(5))
@pytest.mark.parametrize("both_yes", range(5))
def test_jaccard_and_kappa_exact(both_yes, a_only, b_only, both_no):
    a_found = {f"r{i}" for i in range(both_yes + a_only)}
    b_found = {f"r{i}" for i in range(both_yes)} | \
        {f"s{i}" for i in range(b_only)}
    union = both_yes + a_only + b_only
    assert jaccard(a_found, b_found) == (
        None if union == 0 else both_yes / union)
    pairs = ([(True, True)] * both_yes + [(True, False)] * a_only
             + [(False, True)] * b_only + [(False, False)] * both_no)
    n = len(pairs)
    if n == 0:
        assert cohens_kappa(pairs) is None
        return
    po = (both_yes + both_no) / n
    a_yes, b_yes = both_yes + a_only, both_yes + b_only
    pe = (a_yes / n) * (b_yes / n) + (1 - a_yes / n) * (1 - b_yes / n)
    expected = None if pe >= 1.0 else (po - pe) / (1 - pe)
    result = cohens_kappa(pairs)
    if expected is None:
        assert result is None  # undefined, never reported as zero
    else:
        assert result == pytest.approx(expected)
        assert -1.0 <= result <= 1.0


# ------------------------------------------------ rule validation mutations
_MUTATIONS = [
    ("severity", "SEVERE"),
    ("cwe", "CWE-XYZ"),
    ("applicable_engines", ["frida"]),
    ("provenance", "model_generated"),
]


@pytest.mark.parametrize("field,bad", _MUTATIONS, ids=lambda v: str(v))
@pytest.mark.parametrize("rule", CATALOG, ids=lambda r: r.rule_id)
def test_rule_validation_rejects_mutations(rule, field, bad):
    mutated = dataclasses.replace(rule, **{field: bad})
    with pytest.raises(ValueError):
        mutated.validate()
    # The unmutated catalog rule itself always validates.
    assert rule.validate() is rule


# ------------------------------------------------------------------ redaction
_SECRETS = [
    ("api_key=abcd1234efgh", "abcd1234efgh", "[REDACTED]"),
    ("password: hunter2secret", "hunter2secret", "[REDACTED]"),
    ("token='tok_123456789'", "tok_123456789", "[REDACTED]"),
    ("key AKIAIOSFODNN7EXAMPLE end", "AKIAIOSFODNN7EXAMPLE",
     "[REDACTED-AWS-KEY]"),
    ("key AIzaSyA1234567890abcdefghij end", "AIzaSyA1234567890abcdefghij",
     "[REDACTED-GOOGLE-API-KEY]"),
    ("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart end",
     "eyJhbGciOiJIUzI1NiJ9", "[REDACTED-JWT]"),
    ("Authorization Bearer abcdefgh12345678 end", "abcdefgh12345678",
     "Bearer [REDACTED]"),
]
_CONTEXTS = [("", ""), ("prefix ", " suffix"), ("[", "]"), ("log: ", " done"),
             ("x=", ";"), ("(", ")"), ("start\n", "\nend"), ("-- ", " --"),
             ("a b c ", " d e f"), ("{", "}"), ("'quoted ", " quoted'"),
             ("tab\t", "\ttab")]


@pytest.mark.parametrize("prefix,suffix", _CONTEXTS,
                         ids=lambda v: repr(v)[:12])
@pytest.mark.parametrize("text,secret,marker", _SECRETS,
                         ids=lambda v: str(v)[:24])
def test_redaction_removes_secret_keeps_context(text, secret, marker,
                                                prefix, suffix):
    out = redact(prefix + text + suffix)
    assert secret not in out
    assert marker in out
    if prefix.strip(" \n\t'({[-=x"):
        assert prefix.strip() in out


_BENIGN = [
    "password policy is strong", "token count is 3", "api key rotation guide",
    "AKIA123 too short", "Bearer of good news", "the secret ingredient",
    "class CryptoManager extends Base", "https://example.com/path",
    "CWE-327 weak cryptography", "MASVS-CRYPTO-1", "severity HIGH",
    "jadx apktool androguard", "AMASA-STORAGE-001", "AM-001",
    "evidence at MainActivity.java:42", "no findings in this rule",
    "certificate pinning not implemented", "exported activity",
    "shared preferences usage", "cleartext traffic permitted",
]


@pytest.mark.parametrize("text", _BENIGN)
def test_redaction_leaves_benign_text_unchanged(text):
    assert redact(text) == text
    assert redact("") == "" and redact(None) == ""
