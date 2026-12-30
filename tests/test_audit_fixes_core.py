"""Audit fixes 2026-12-30 (core): correlation/compare honesty, duplicate
records, concurrent storage, report validation, risk absence labelling,
redaction coverage, evidence-location normalisation.

All fixtures synthetic.  Files under test are only the disjoint core
set: correlation, compare, models, storage, reports, risk, redaction.
"""
import hashlib
import re
import zlib
from concurrent.futures import ThreadPoolExecutor

import pytest

from amasa.catalog import get_catalog
from amasa.compare import compare_jobs
from amasa.correlation import _normalise_location, correlate
from amasa.models import EngineResult, Evidence, Job, ResultStatus
from amasa.redaction import redact, redact_obj
from amasa.reports import (correlation_report_pdf, engine_report_pdf,
                           generate_all_reports)
from amasa.risk import NOISE_FLOOR_RULES, compute_risk
from amasa.storage import ComparisonStore, JobStore

CATALOG = get_catalog()
ALL_ENGINE = [r for r in CATALOG if len(r.applicable_engines) == 3]
SHA = hashlib.sha256(b"audit-core").hexdigest()


def _result(job_id, sha, engine, rule_id, status, location="App.java",
            kind="observed", confidence=None, reference=None):
    evidence = []
    if status == ResultStatus.FOUND:
        evidence = [Evidence(reference=reference or f"{location}:10",
                             location=location, kind=kind)]
    return EngineResult(
        job_id=job_id, apk_sha256=sha, engine=engine,
        engine_version="synthetic-test", rule_id=rule_id, status=status,
        evidence=evidence, confidence=confidence,
        error="" if status in (ResultStatus.FOUND, ResultStatus.NOT_FOUND)
        else f"{status.value} in synthetic fixture")


def make_job(job_id="audit-job-1", statuses=None, raw=None, coverage=None):
    """Full-catalog job; missing statuses default to NOT_FOUND."""
    statuses = statuses or {}
    sha = hashlib.sha256(job_id.encode()).hexdigest()
    results = []
    for rule in CATALOG:
        for engine in rule.applicable_engines:
            status = statuses.get((engine, rule.rule_id),
                                  ResultStatus.NOT_FOUND)
            results.append(_result(job_id, sha, engine, rule.rule_id, status))
    return Job(job_id=job_id, apk_name=f"{job_id}.apk", apk_sha256=sha,
               package="com.example.audit", synthetic=True, results=results,
               raw_outputs=raw or {}, artifact_coverage=coverage or {})


def _row(job, rule_id):
    return next(r for r in correlate(job) if r.rule.rule_id == rule_id)


def _pdf_text(data: bytes) -> str:
    chunks = []
    for stream in re.findall(rb"stream\n(.*?)endstream", data, re.S):
        try:
            chunks.append(zlib.decompress(stream).decode("latin-1"))
        except zlib.error:
            chunks.append(stream.decode("latin-1", "ignore"))
    return "\n".join(chunks)


# ------------------------------------------------- 1. NO_FINDING honesty
def test_no_finding_requires_all_applicable_engines_completed():
    rule = ALL_ENGINE[0].rule_id
    partial = make_job(statuses={
        ("jadx", rule): ResultStatus.NOT_FOUND,
        ("apktool", rule): ResultStatus.NOT_EVALUATED,
        ("androguard", rule): ResultStatus.NOT_FOUND})
    row = _row(partial, rule)
    assert row.classification.value == "INSUFFICIENT_DATA"
    assert row.evidence_agreement == "insufficient"

    errored = make_job(statuses={
        ("jadx", rule): ResultStatus.NOT_FOUND,
        ("apktool", rule): ResultStatus.ENGINE_ERROR,
        ("androguard", rule): ResultStatus.NOT_FOUND})
    assert _row(errored, rule).classification.value == "INSUFFICIENT_DATA"

    clean = make_job()  # every applicable engine NOT_FOUND
    row = _row(clean, rule)
    assert row.classification.value == "NO_FINDING"
    assert row.evidence_agreement == "none"


def test_no_finding_with_missing_record_is_insufficient():
    rule = ALL_ENGINE[0]
    job = make_job()
    job.results = [r for r in job.results
                   if not (r.engine == "apktool" and r.rule_id == rule.rule_id)]
    assert _row(job, rule.rule_id).classification.value == "INSUFFICIENT_DATA"


def test_no_finding_two_engine_rule_ignores_not_applicable():
    rule = next(r for r in CATALOG if len(r.applicable_engines) == 2)
    row = _row(make_job(), rule.rule_id)
    assert row.classification.value == "NO_FINDING"


def test_compare_not_evaluated_never_fixed_or_new():
    rule = ALL_ENGINE[0].rule_id
    found_all = {(e, rule): ResultStatus.FOUND
                 for e in ("jadx", "apktool", "androguard")}

    # Was found everywhere; v2 jadx NOT_EVALUATED, others NOT_FOUND.
    old = make_job("audit-old-1", found_all)
    new = make_job("audit-new-1", {("jadx", rule): ResultStatus.NOT_EVALUATED})
    c = compare_jobs(old, new).to_dict()
    assert rule not in [e["rule_id"]
                        for e in c["correlation"]["fixed_findings"]]
    nc = {e["rule_id"]: e for e in c["correlation"]["not_comparable"]}
    assert "NOT_EVALUATED" in nc[rule]["reason"]
    assert "not counted as fixed" in nc[rule]["reason"]
    assert c["verdict"] != "improved"
    assert rule not in [e["rule_id"] for e in c["engines"]["jadx"]["fixed"]]

    # Mirror image: v1 incomplete, v2 found -> never "new".
    old2 = make_job("audit-old-2",
                    {("apktool", rule): ResultStatus.NOT_EVALUATED})
    new2 = make_job("audit-new-2", found_all)
    c2 = compare_jobs(old2, new2).to_dict()
    assert rule not in [e["rule_id"]
                        for e in c2["correlation"]["new_findings"]]
    nc2 = {e["rule_id"]: e for e in c2["correlation"]["not_comparable"]}
    assert "not counted as new" in nc2[rule]["reason"]


def test_compare_agreement_change_with_incomplete_side_not_comparable():
    rule = ALL_ENGINE[0].rule_id
    old = make_job("audit-old-3", {("jadx", rule): ResultStatus.FOUND,
                                   ("apktool", rule): ResultStatus.FOUND})
    new = make_job("audit-new-3", {("jadx", rule): ResultStatus.FOUND,
                                   ("apktool", rule):
                                       ResultStatus.NOT_EVALUATED})
    c = compare_jobs(old, new).to_dict()
    assert rule in [e["rule_id"]
                    for e in c["correlation"]["persistent_findings"]]
    assert rule not in [e["rule_id"]
                        for e in c["correlation"]["agreement_changed"]]
    assert rule in [e["rule_id"]
                    for e in c["correlation"]["not_comparable"]]


# ------------------------------------------------------- 2. duplicates
def test_job_from_dict_rejects_duplicate_engine_rule():
    job = make_job("audit-dup-1")
    payload = job.to_dict()
    payload["results"].append(dict(payload["results"][0]))
    with pytest.raises(ValueError, match="duplicate"):
        Job.from_dict(payload)


def test_correlate_duplicate_records_merge_not_last_win():
    rule = ALL_ENGINE[0].rule_id
    for order in (0, 1):
        job = make_job(f"audit-dup-{order + 2}")
        sha = job.apk_sha256
        found = _result(job.job_id, sha, "jadx", rule, ResultStatus.FOUND)
        not_found = _result(job.job_id, sha, "jadx", rule,
                            ResultStatus.NOT_FOUND)
        pair = [found, not_found] if order == 0 else [not_found, found]
        job.results = [r for r in job.results
                       if not (r.engine == "jadx" and r.rule_id == rule)]
        job.results.extend(pair)
        row = _row(job, rule)
        # FOUND is never hidden by a duplicate, whatever the order.
        assert row.statuses["jadx"] == ResultStatus.FOUND
        assert any("duplicate" in note for note in row.limitations)


# ------------------------------------------------- 3. concurrent storage
def test_concurrent_save_same_job_unique_tmp(tmp_path):
    store = JobStore(tmp_path)
    jobs = [make_job("audit-conc-1") for _ in range(8)]
    for i, job in enumerate(jobs):
        job.apk_name = f"build-{i}.apk"
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda j: store.save(j, generate_reports=False), jobs))
    loaded = store.load("audit-conc-1")  # complete, valid JSON
    assert loaded.apk_name.startswith("build-")
    assert not list(tmp_path.rglob("*.tmp"))


def test_concurrent_report_generation_and_comparison_save(tmp_path):
    job = make_job("audit-conc-2")
    out = tmp_path / "reports"
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda _i: generate_all_reports(job, out), range(4)))
    for name in ("report_jadx.pdf", "report_correlation.pdf"):
        assert (out / name).read_bytes().startswith(b"%PDF-")
    assert not list(tmp_path.rglob("*.tmp"))

    comparison = compare_jobs(make_job("audit-conc-old"),
                              make_job("audit-conc-new"))
    cstore = ComparisonStore(tmp_path)
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda _i: cstore.save(comparison), range(4)))
    assert cstore.load(comparison.compare_id).compare_id == comparison.compare_id
    assert not list(tmp_path.rglob("*.tmp"))


# ------------------------------------------- 4. report stored-data safety
@pytest.mark.parametrize("stored_risk", [
    "junk", 42, {"job_risk_score": "high"},
    {"job_risk_score": 10, "findings": "nope", "findings_scored": 1,
     "max_cvss": 1, "max_epss_estimate": 0.1, "note": "x",
     "ssvc_actions": {"Act": 0, "Attend": 0, "Track": 0}},
    {"job_risk_score": float("nan"), "findings": [], "findings_scored": 0,
     "max_cvss": 0, "max_epss_estimate": 0, "note": "x",
     "ssvc_actions": {"Act": 0, "Attend": 0, "Track": 0}},
])
def test_reports_regenerate_invalid_stored_risk(stored_risk):
    job = make_job("audit-risk-1", raw={"risk_engine": stored_risk})
    data = correlation_report_pdf(job)
    assert data.startswith(b"%PDF-")
    assert "regenerated from the stored results" in _pdf_text(data)


@pytest.mark.parametrize("coverage", [
    ["not", "a", "dict"], "junk", 42,
    {"truncation_warning": 12345, "files_scanned": {"nested": [1, 2]}},
])
def test_engine_report_invalid_coverage_no_crash(coverage):
    job = make_job("audit-cov-1", coverage={"jadx": coverage})
    assert engine_report_pdf(job, "jadx").startswith(b"%PDF-")


def test_report_truncation_notes_risk_and_coverage():
    # >30 scored findings -> risk table truncation note.
    statuses = {("jadx", r.rule_id): ResultStatus.FOUND
                for r in CATALOG[:35] if "jadx" in r.applicable_engines}
    job = make_job("audit-trunc-1", statuses=statuses)
    job.raw_outputs["risk_engine"] = compute_risk(job)
    assert job.raw_outputs["risk_engine"]["findings_scored"] > 30
    text = _pdf_text(correlation_report_pdf(job))
    assert "Truncation note: showing the first 30 of" in text

    big_coverage = {f"artifact_{i}": "x" * 600 for i in range(60)}
    job2 = make_job("audit-trunc-2", coverage={"jadx": big_coverage})
    text2 = _pdf_text(engine_report_pdf(job2, "jadx"))
    assert "Truncation note: showing 50 of 60" in text2


def test_compare_malformed_stored_risk_no_crash():
    old = make_job("audit-cmp-risk-old", raw={"risk_engine": "junk"})
    new = make_job("audit-cmp-risk-new",
                   raw={"risk_engine": {"adjusted_health": "high",
                                        "adjusted_risk_score": True}})
    c = compare_jobs(old, new).to_dict()
    assert c["risk"]["v1"]["health"] is None
    assert c["risk"]["v2"]["adjusted_risk"] is None
    assert c["risk"]["delta"]["health"] is None


# ------------------------------------------ 5. inferred absence labelling
def _strong_rule():
    return next(r for r in CATALOG
                if r.detector_quality == "strong"
                and r.rule_id not in NOISE_FLOOR_RULES
                and len(r.applicable_engines) == 3)


def test_inferred_absence_not_from_confidence_alone():
    rule = _strong_rule()
    # Weak presence detector: low confidence, observed evidence.
    job = make_job("audit-abs-1")
    sha = job.apk_sha256
    job.results = [r for r in job.results if r.rule_id != rule.rule_id]
    job.results.append(_result(job.job_id, sha, "jadx", rule.rule_id,
                               ResultStatus.FOUND, confidence=0.3))
    finding = next(f for f in compute_risk(job)["findings"]
                   if f["rule_id"] == rule.rule_id)
    assert finding["inferred_absence"] is False
    assert "inferred absence" not in finding["triage_label"]

    # Absence evidence at HIGH confidence is still inferred absence.
    job2 = make_job("audit-abs-2")
    job2.results = [r for r in job2.results if r.rule_id != rule.rule_id]
    job2.results.append(_result(
        job2.job_id, job2.apk_sha256, "jadx", rule.rule_id,
        ResultStatus.FOUND, location="/tmp/x/jadx_artifacts",
        reference="jadx_artifacts:control-not-observed",
        kind="inferred", confidence=0.9))
    finding2 = next(f for f in compute_risk(job2)["findings"]
                    if f["rule_id"] == rule.rule_id)
    assert finding2["inferred_absence"] is True
    assert "inferred absence" in finding2["triage_label"]

    # Mixed observed + inferred across engines -> observed.
    job2.results.append(_result(job2.job_id, job2.apk_sha256, "apktool",
                                rule.rule_id, ResultStatus.FOUND,
                                confidence=0.8))
    finding3 = next(f for f in compute_risk(job2)["findings"]
                    if f["rule_id"] == rule.rule_id)
    assert finding3["inferred_absence"] is False


# ------------------------------------------------------------ 6. redaction
@pytest.mark.parametrize("text,secret", [
    ("client_secret=abc123secretvalue", "abc123secretvalue"),
    ("my_secret = abc123secretvalue", "abc123secretvalue"),
    ("app_secret: abc123secretvalue", "abc123secretvalue"),
    ("clientSecret=\"abc123secretvalue\"", "abc123secretvalue"),
    ('{"password": "correct horse battery"}', "correct horse"),
    ("password = \"correct horse battery staple\" end", "correct horse"),
    ("password='multi word secret' end", "multi word"),
    ('prefs.putString("password", "hunter2secretvalue")', "hunter2secretvalue"),
    ('putString("user_password", "hunter2secretvalue")', "hunter2secretvalue"),
    ('putString(KEY_PASSWORD, "hunter2secretvalue")', "hunter2secretvalue"),
    ("Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA=="),
    ("Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA=="),
    ("https://alice:s3cr3tpassvalue@example.com/path", "s3cr3tpassvalue"),
    ("https://tokenvalue123@example.com/path", "tokenvalue123"),
    ("github_pat_11ABCDEFG0aBcDeFgHiJkL_mNoPqRsTuVwXyZ0123456789",
     "github_pat_11ABCDEFG0"),
    ("ghp_abcdefghijklmnopqrstuvwxyz0123456789", "ghp_abcdefghij"),
    ("sk-proj-abcdefghijklmnopqrstuvwxyz012345", "sk-proj-abcdefghij"),
    ("sk-abcdefghijklmnopqrstuvwxyz012345", "sk-abcdefghij"),
    ("xoxb-123456789012-abcdefghijkl", "xoxb-123456789012"),
    ('<string name="api_key">abc123secretvalue</string>', "abc123secretvalue"),
    ("https://example.com/cb?api_key=abc123secretvalue&next=/home",
     "abc123secretvalue"),
])
def test_redaction_audit_cases(text, secret):
    out = redact(text)
    assert secret not in out
    assert "REDACTED" in out


@pytest.mark.parametrize("text", [
    "password policy is strong", "token count is 3",
    "Basic authentication is used", "https://example.com/path",
    'putString("username", "bob")', "severity: HIGH",
    "evidence at MainActivity.java:42",
])
def test_redaction_benign_unchanged(text):
    assert redact(text) == text


def test_redact_obj_sensitive_dict_keys():
    out = redact_obj({
        "password": "correct horse battery",
        "client_secret": "abc123secretvalue",
        "nested": {"api_key": "abc123secretvalue", "count": 3},
        "token_count": 3,
        "password_policy": "12+ chars",
        "auth": {"username": "bob", "value": "abc123secretvalue"},
        "note": "client_secret=abc123secretvalue",
        "ghp_abcdefghijklmnopqrstuvwxyz0123456789": 1,
    })
    assert out["password"] == "[REDACTED]"
    assert out["client_secret"] == "[REDACTED]"
    assert out["nested"] == {"api_key": "[REDACTED]", "count": 3}
    assert out["token_count"] == 3
    assert out["password_policy"] == "12+ chars"
    assert out["auth"] == "[REDACTED]"
    assert "abc123secretvalue" not in str(out)
    assert not any("ghp_" in str(k) for k in out)


# --------------------------------------------- 7. evidence locations
@pytest.mark.parametrize("a,b", [
    ("classes.dex.strings.txt", "classes.dex"),
    ("classes2.dex.strings.txt", "classes2.dex"),
    ("AndroidManifest.xml.strings.txt", "AndroidManifest.xml"),
    ("resources.arsc.strings.txt", "resources.arsc"),
    ("sources/com/example/Utils.java", "smali/com/example/Utils.smali"),
    ("sources/com/example/Utils.java",
     "smali_classes2/com/example/Utils.smali"),
    ("com.example.Utils", "com/example/Utils.java"),
    ("res/values/strings.xml", "resources/res/values/strings.xml"),
    ("assets__config.json.txt", "assets/config.json"),
    ("jadx_artifacts:control-not-observed",
     "apktool_artifacts:control-not-observed"),
])
def test_location_normalise_matches(a, b):
    assert _normalise_location(a) == _normalise_location(b)
    assert _normalise_location(a)


def test_location_basename_collision_guard():
    assert _normalise_location("com/a/Utils.java") != \
        _normalise_location("org/b/Utils.java")
    assert _normalise_location("com/a/strings.xml") != \
        _normalise_location("res/values/strings.xml")


def test_correlate_absence_evidence_matches_across_engines():
    rule = ALL_ENGINE[0].rule_id
    job = make_job("audit-loc-1")
    sha = job.apk_sha256
    job.results = [r for r in job.results if r.rule_id != rule]
    for engine in ("jadx", "apktool", "androguard"):
        job.results.append(_result(
            job.job_id, sha, engine, rule, ResultStatus.FOUND,
            location=f"/tmp/scan/{engine}_artifacts",
            reference=f"{engine}_artifacts:control-not-observed",
            kind="inferred"))
    row = _row(job, rule)
    assert row.classification.value == "AGREEMENT_3"
    assert row.evidence_agreement == "matched"


def test_correlate_basename_collision_is_ambiguous():
    rule = ALL_ENGINE[0].rule_id
    job = make_job("audit-loc-2")
    sha = job.apk_sha256
    job.results = [r for r in job.results if r.rule_id != rule]
    job.results.append(_result(job.job_id, sha, "jadx", rule,
                               ResultStatus.FOUND,
                               location="sources/com/a/Utils.java"))
    job.results.append(_result(job.job_id, sha, "apktool", rule,
                               ResultStatus.FOUND,
                               location="smali/org/b/Utils.smali"))
    row = _row(job, rule)
    assert row.classification.value == "AGREEMENT_2"
    assert row.evidence_agreement == "ambiguous"


def test_compare_persistent_absence_no_location_churn():
    rule = ALL_ENGINE[0].rule_id
    jobs = []
    for job_id in ("audit-loc-old", "audit-loc-new"):
        job = make_job(job_id)
        job.results = [r for r in job.results if r.rule_id != rule]
        job.results.append(_result(
            job_id, job.apk_sha256, "jadx", rule, ResultStatus.FOUND,
            location=f"/tmp/{job_id}/jadx_artifacts",
            reference="jadx_artifacts:control-not-observed",
            kind="inferred"))
        jobs.append(job)
    c = compare_jobs(jobs[0], jobs[1]).to_dict()
    persistent = {e["rule_id"]: e for e in c["engines"]["jadx"]["persistent"]}
    assert persistent[rule]["evidence_locations_added"] == []
    assert persistent[rule]["evidence_locations_removed"] == []
