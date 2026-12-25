"""Dual-catalog v2: loader, AMASA Index scoring, correlation contract."""
import pytest

from amasa.demo import build_demo_job
from amasa.dual_catalog import (dual_catalog_metadata, get_dual_rule,
                                load_dual_catalog, rules_by_category,
                                rules_by_priority, validate_dual_catalog)
from amasa.dual_correlation import correlate, exclusion_reason
from amasa.risk import amasa_index, compute_risk


# --- catalog ---------------------------------------------------------------

def test_catalog_counts_priorities_categories():
    rules = load_dual_catalog()
    assert len(rules) == 110
    assert [r.id for r in rules] == [f"AM-{n:03d}" for n in range(1, 111)]
    assert len(rules_by_priority("P1")) == 28
    assert len(rules_by_priority("P2")) == 72
    assert len(rules_by_priority("P3")) == 10
    meta = dual_catalog_metadata()
    assert meta["by_category"] == {
        "Authentication and authorization": 14,
        "Code and native security": 16,
        "Components and IPC": 18,
        "Configuration, privacy and dependencies": 4,
        "Cryptography": 18,
        "Network and TLS": 10,
        "Storage and secrets": 18,
        "WebView": 12,
    }
    assert len(rules_by_category("WebView")) == 12
    first = get_dual_rule("AM-001")
    assert first.priority == "P1" and first.cwe.startswith("CWE-")
    assert first.static_evidence and first.dynamic_validation
    with pytest.raises(KeyError):
        get_dual_rule("AM-999")
    with pytest.raises(ValueError):
        rules_by_priority("P9")


def test_catalog_validation_rejects_duplicates_and_gaps():
    rules = load_dual_catalog()
    with pytest.raises(ValueError):
        validate_dual_catalog(rules[:-1])               # 109 rules
    with pytest.raises(ValueError):
        validate_dual_catalog(rules[:-1] + [rules[0]])  # duplicate id


# --- AMASA Index -----------------------------------------------------------

def test_amasa_index_formula_exact_example():
    assert amasa_index(8.1, 0.70) == 77.7
    assert amasa_index(10.0, 1.0) == 100.0
    assert amasa_index(0.0, 0.0) == 0.0


def test_amasa_index_na_handling():
    assert amasa_index(None, 0.7) is None
    assert amasa_index(8.1, None) is None
    assert amasa_index(None, None) is None
    with pytest.raises(ValueError):
        amasa_index(11.0, 0.5)
    with pytest.raises(ValueError):
        amasa_index(5.0, 1.5)


def test_risk_findings_carry_index_and_na_official_metrics():
    risk = compute_risk(build_demo_job())
    assert risk["composite_label"] == \
        "internal experimental index, not official/calibrated"
    indices = []
    for f in risk["findings"]:
        assert f["amasa_index"] == amasa_index(
            f["cvss_score"], f["business_criticality"])
        assert f["business_criticality_rationale"]
        assert f["composite_label"] == risk["composite_label"]
        # No verified CVE input -> official metrics stay N/A.
        assert f["epss_official"] is None
        assert f["lev_official"] is None
        assert f["kev"] is None
        assert f["cve_id"] is None
        indices.append(f["amasa_index"])
    assert risk["max_amasa_index"] == max(indices)
    assert risk["mean_amasa_index"] == round(sum(indices) / len(indices), 1)
    # Backward-compatible keys still present.
    for key in ("job_risk_score", "max_composite_risk",
                "mean_composite_risk", "ssvc_actions", "findings"):
        assert key in risk


def test_risk_business_criticality_override_and_unknown():
    job = build_demo_job()
    risk = compute_risk(job, business_criticality=0.70)
    assert all(f["business_criticality"] == 0.70 for f in risk["findings"])
    one = risk["findings"][0]
    assert one["amasa_index"] == amasa_index(one["cvss_score"], 0.70)

    unknown = compute_risk(job, business_criticality={one["rule_id"]: None})
    f0 = next(f for f in unknown["findings"] if f["rule_id"] == one["rule_id"])
    assert f0["business_criticality"] is None
    assert f0["amasa_index"] is None


def test_risk_official_metrics_only_from_verified_cve_data():
    job = build_demo_job()
    rule_id = compute_risk(job)["findings"][0]["rule_id"]
    verified = compute_risk(job, cve_data={rule_id: {
        "cve_id": "CVE-2024-12345", "verified": True,
        "epss_official": 0.42, "lev_official": 0.5, "kev": True}})
    f = next(x for x in verified["findings"] if x["rule_id"] == rule_id)
    assert (f["cve_id"], f["epss_official"], f["lev_official"], f["kev"]) == \
        ("CVE-2024-12345", 0.42, 0.5, True)

    unverified = compute_risk(job, cve_data={rule_id: {
        "cve_id": "CVE-2024-12345", "epss_official": 0.42, "kev": True}})
    f = next(x for x in unverified["findings"] if x["rule_id"] == rule_id)
    assert f["epss_official"] is None and f["kev"] is None


# --- correlation contract --------------------------------------------------

def test_correlation_classifies_validated_dynamic_static():
    out = correlate(
        static_findings=[
            {"rule_id": "AM-001", "component": "LoginActivity",
             "method": "hashPassword"},
            {"rule_id": "AMASA-STORAGE-001", "component": "Prefs"},  # v1 id
        ],
        dynamic_events=[
            {"rule_id": "AM-001", "component": "LoginActivity",
             "method": "hashPassword", "event": "MessageDigest MD5"},
            {"rule_id": "AM-065", "asset": "https://api.example.test"},
        ])
    by_rule = {f["rule_id"]: f["classification"] for f in out["findings"]}
    assert by_rule == {"AM-001": "runtime_validated",
                       "AMASA-STORAGE-001": "static_only",
                       "AM-065": "dynamic_only"}
    assert out["summary"]["runtime_validated"] == 1
    assert out["summary"]["scored_findings"] == 3
    assert out["informational"] == []


def test_correlation_root_cause_dedupe_retains_rule_tags():
    out = correlate(
        static_findings=[
            {"rule_id": "AM-019", "component": "ApiClient",
             "root_cause": "cleartext-api", "tags": ["network"]},
            {"rule_id": "AMASA-NETWORK-003", "component": "ApiClient",
             "root_cause": "cleartext-api", "tags": ["tls"]},
        ],
        dynamic_events=[
            {"rule_id": "AM-020", "asset": "http://api.example.test",
             "root_cause": "cleartext-api"},
        ])
    assert len(out["findings"]) == 1
    merged = out["findings"][0]
    assert merged["classification"] == "runtime_validated"
    assert set(merged["rule_ids"]) == \
        {"AM-019", "AMASA-NETWORK-003", "AM-020"}
    assert set(merged["tags"]) == {"network", "tls"}


@pytest.mark.parametrize("weak", [
    {"rule_id": "AM-100", "signal": "permission_only",
     "title": "Dangerous permission declared"},
    {"rule_id": "AM-101", "title": "API usage of Cipher detected"},
    {"rule_id": "AM-102", "title": "Public identifier in manifest"},
    {"rule_id": "AM-103", "title": "JavaScript enabled in WebView"},
    {"rule_id": "AM-104", "title": "Reflection used in loader"},
    {"rule_id": "AM-105", "title": "Native library loaded: libfoo.so"},
    {"rule_id": "AM-106",
     "title": "Firebase URL https://x.firebaseio.com present"},
])
def test_correlation_exclusions_are_informational_not_scored(weak):
    assert exclusion_reason(weak) is not None
    out = correlate([weak], [])
    assert out["findings"] == []
    assert len(out["informational"]) == 1
    assert out["informational"][0]["scored"] is False
    assert out["informational"][0]["classification"] == "informational"
    assert out["summary"]["informational_excluded"] == 1


def test_correlation_corroborated_weak_signal_is_scored():
    weak = {"rule_id": "AM-103", "component": "HelpWebView",
            "title": "JavaScript enabled in WebView"}
    event = {"rule_id": "AM-103", "component": "HelpWebView",
             "event": "JS bridge exposed token to page"}
    out = correlate([weak], [event])
    assert out["informational"] == []
    assert out["findings"][0]["classification"] == "runtime_validated"
    assert out["findings"][0]["scored"] is True
