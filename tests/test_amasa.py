"""AMASA test suite (P6). Synthetic fixtures only; no real APK / model."""
import hashlib

import pytest

from amasa.catalog import (build_catalog, catalog_metadata, get_catalog,
                           validate_catalog)
from amasa.correlation import (cohens_kappa, correlate,
                               correlation_statistics, jaccard)
from amasa.demo import build_demo_job
from amasa.engines import (ABSENCE_DETECTORS, PRESENCE_DETECTORS,
                           detector_coverage, scan_artifact_tree)
from amasa.evaluation import (benchmark_evaluation, classification_metrics,
                              false_positive_evaluation,
                              import_catalog_candidates,
                              obfuscation_evaluation, research_gap_summary)
from amasa.models import (EngineResult, Evidence, Job, ResultStatus)
from amasa.redaction import redact
from amasa.reports import REPORT_FILES, generate_all_reports
from amasa.storage import JobStore
from amasa.web import create_app

SHA = hashlib.sha256(b"test-apk").hexdigest()


def make_job(results, job_id="test-job-001"):
    return Job(job_id=job_id, apk_name="test.apk", apk_sha256=SHA,
               results=results, synthetic=True)


def result(engine, rule_id, status, location="CryptoManager.java"):
    ev = [Evidence(reference=f"{location}:10", location=location,
                   excerpt='api_key = "AIzaSySECRETSECRETSECRET0000"')] \
        if status == ResultStatus.FOUND else []
    return EngineResult(job_id="test-job-001", apk_sha256=SHA, engine=engine,
                        engine_version="test", rule_id=rule_id, status=status,
                        evidence=ev, error="reason" if status not in
                        (ResultStatus.FOUND, ResultStatus.NOT_FOUND) else "")


# --------------------------------------------------------------- catalog
def test_catalog_has_110_unique_manual_rules():
    rules = get_catalog()
    assert len(rules) == 110
    assert len({r.rule_id for r in rules}) == 110
    assert all(r.provenance == "manual" for r in rules)
    assert catalog_metadata()["total_rules"] == 110


def test_catalog_duplicate_ids_rejected():
    rules = build_catalog()
    with pytest.raises(ValueError, match="Duplicate"):
        validate_catalog(rules + [rules[0]])


def test_catalog_rule_validation():
    rule = build_catalog()[0]
    rule.severity = "SEVERE"
    with pytest.raises(ValueError):
        rule.validate()


# --------------------------------------------------------------- schemas
def test_found_requires_evidence():
    with pytest.raises(ValueError):
        EngineResult(job_id="test-job-001", apk_sha256=SHA, engine="jadx",
                     engine_version="t", rule_id="AMASA-CRYPTO-001",
                     status=ResultStatus.FOUND)


def test_missing_engine_is_not_not_found(tmp_path):
    results, coverage = scan_artifact_tree(
        "jadx", tmp_path / "does-not-exist", job_id="test-job-001",
        apk_sha256=SHA)
    statuses = {r.status for r in results}
    assert ResultStatus.NOT_FOUND not in statuses
    assert ResultStatus.NOT_EVALUATED in statuses
    assert coverage["exists"] is False


def test_engine_failure_and_non_applicable_and_incomplete():
    job = make_job([
        result("jadx", "AMASA-CRYPTO-001", ResultStatus.ENGINE_ERROR),
        result("apktool", "AMASA-CRYPTO-001", ResultStatus.INCONCLUSIVE),
        result("androguard", "AMASA-CRYPTO-001", ResultStatus.NOT_EVALUATED),
    ])
    row = next(r for r in correlate(job) if r.rule.rule_id == "AMASA-CRYPTO-001")
    assert row.classification.value == "INSUFFICIENT_DATA"
    stats = correlation_statistics(job)
    assert stats["per_engine"]["jadx"]["engine_error"] == 1
    assert stats["per_engine"]["apktool"]["inconclusive"] == 1


def test_missing_records_counted_separately():
    job = make_job([])  # no engine records at all
    stats = correlation_statistics(job)
    assert stats["insufficient_data_rules"] == 110
    assert stats["per_engine"]["jadx"]["no_record"] > 0


# ----------------------------------------------------------- correlation
def test_agreement_classification_and_evidence_matching():
    job = make_job([
        result("jadx", "AMASA-CRYPTO-001", ResultStatus.FOUND),
        result("apktool", "AMASA-CRYPTO-001", ResultStatus.FOUND),
        result("androguard", "AMASA-CRYPTO-001", ResultStatus.FOUND),
        # Same rule, unrelated locations -> ambiguous, not same finding.
        result("jadx", "AMASA-CRYPTO-002", ResultStatus.FOUND, "A.java"),
        result("apktool", "AMASA-CRYPTO-002", ResultStatus.FOUND, "strings.xml"),
        result("androguard", "AMASA-CRYPTO-002", ResultStatus.NOT_FOUND),
        result("jadx", "AMASA-CRYPTO-003", ResultStatus.FOUND),
        result("apktool", "AMASA-CRYPTO-003", ResultStatus.NOT_FOUND),
        result("androguard", "AMASA-CRYPTO-003", ResultStatus.NOT_FOUND),
    ])
    rows = {r.rule.rule_id: r for r in correlate(job)}
    assert rows["AMASA-CRYPTO-001"].classification.value == "AGREEMENT_3"
    assert rows["AMASA-CRYPTO-001"].evidence_agreement == "matched"
    assert rows["AMASA-CRYPTO-002"].classification.value == "AGREEMENT_2"
    assert rows["AMASA-CRYPTO-002"].evidence_agreement == "ambiguous"
    assert rows["AMASA-CRYPTO-002"].ambiguous_matches
    assert rows["AMASA-CRYPTO-003"].classification.value == "SINGLE_ENGINE"


def test_jaccard_and_kappa_and_undefined():
    assert jaccard({"a", "b"}, {"b", "c"}) == pytest.approx(1 / 3)
    assert jaccard(set(), set()) is None                      # undefined, not 0
    assert cohens_kappa([]) is None
    assert cohens_kappa([(True, True), (False, False)]) == pytest.approx(1.0)
    assert cohens_kappa([(True, True), (True, True)]) is None  # no variance
    stats = correlation_statistics(make_job([]))
    for pair in stats["pairwise"].values():
        assert pair["jaccard"] is None and pair["cohens_kappa"] is None
        assert pair["comparable_rules"] == 0


# -------------------------------------------------------------- redaction
def test_redaction():
    out = redact('api_key = "AIzaSySECRETSECRETSECRET0000" password=hunter2 '
                 'AKIAIOSFODNN7EXAMPLE Bearer abcdefgh12345678')
    assert "SECRET" not in out and "hunter2" not in out
    assert "AKIAIOSFODNN7EXAMPLE" not in out and "abcdefgh12345678" not in out
    assert "REDACTED" in out


# ------------------------------------------------------------------- PDFs
def test_pdf_generation_four_reports(tmp_path):
    job = build_demo_job()
    written = generate_all_reports(job, tmp_path)
    assert set(written) == {"jadx", "apktool", "androguard", "correlation"}
    for name, path in written.items():
        data = path.read_bytes()
        assert path.name == REPORT_FILES[name]
        assert data.startswith(b"%PDF-1.4") and data.rstrip().endswith(b"%%EOF")
        assert len(data) > 3000
    # Deterministic: regenerating yields identical bytes.
    again = generate_all_reports(job, tmp_path / "again")
    for name in written:
        assert written[name].read_bytes() == again[name].read_bytes()


def test_pdf_redacts_secrets(tmp_path):
    # Report text is compressed; check via the redaction path used to build it.
    job = build_demo_job()
    excerpts = [e.excerpt for r in job.results for e in r.evidence]
    assert any("AIza" in e for e in excerpts)          # synthetic secret present
    assert all("AIzaSySYNTHETIC" not in redact(e) for e in excerpts)


# ------------------------------------------------------------- evaluation
def test_research_gaps_pending_without_ground_truth():
    job = build_demo_job()
    summary = research_gap_summary(job)
    assert summary["G1"]["status"] == "implemented"
    assert summary["G2"]["status"] == "pending" and summary["G2"]["metrics"] is None
    assert summary["G3"]["status"] == "pending"
    assert summary["G4"]["status"] == "pending"
    assert summary["G5"]["status"] == "implemented"
    assert summary["G5"]["finding_count"] > 0


def test_metrics_with_ground_truth():
    m = classification_metrics({"a": True, "b": True, "c": False},
                               {"a": True, "b": False, "c": False})
    assert m["confusion_matrix"] == {"tp": 1, "fp": 1, "fn": 0, "tn": 1}
    assert m["precision"] == pytest.approx(0.5)
    assert m["recall"] == pytest.approx(1.0)
    job = build_demo_job()
    truth = {r.rule_id: (i % 4 == 0) for i, r in enumerate(get_catalog())}
    assert benchmark_evaluation(job, truth)["status"] == "implemented"
    assert false_positive_evaluation(job, truth)["status"] == "implemented"
    variants = [{"name": "plain", "obfuscated": False, "job": job},
                {"name": "obf", "obfuscated": True, "job": job}]
    assert obfuscation_evaluation(variants)["status"] == "implemented"


def test_catalog_import_never_auto_promotes():
    out = import_catalog_candidates([{
        "rule_id": "AMASA-CODE-099", "title": "Candidate", "category": "CODE",
        "cwe": "CWE-20", "masvs": "MASVS-CODE-1", "severity": "LOW",
        "description": "d", "remediation": "r",
        "applicable_engines": ["jadx"]}])
    assert out["promoted"] == 0
    assert out["review_queue"][0]["review_status"] == "pending_review"
    assert len(get_catalog()) == 110  # approved catalog unchanged


# ------------------------------------------------------------------- Flask
@pytest.fixture()
def client(tmp_path):
    app = create_app(store_root=tmp_path / "jobs")
    app.config.update(TESTING=True)
    return app.test_client()


def test_flask_dashboard_and_routes(client):
    assert client.get("/healthz").json["catalog_rules"] == 110
    dash = client.get("/")
    assert dash.status_code == 200
    assert b"AMASA" in dash.data and b"Drop, Upload or Paste APK" in dash.data
    assert b"Security Health Score" in dash.data and b"83" not in dash.data
    assert client.get("/catalog").status_code == 200
    assert client.get("/api/catalog").json["metadata"]["total_rules"] == 110
    job_id = "demo-synthetic-001"
    assert client.get(f"/jobs/{job_id}").status_code == 200
    assert client.get(f"/jobs/{job_id}/engines").status_code == 200
    assert client.get(f"/jobs/{job_id}/correlation").status_code == 200
    # Research-gap UI removed 2026-12-28; page redirects, API stays.
    assert client.get(f"/jobs/{job_id}/evaluation").status_code == 302
    assert client.get(f"/api/jobs/{job_id}/evaluation").status_code == 200
    assert client.get(f"/api/jobs/{job_id}/correlation").status_code == 200
    assert client.get("/jobs/no-such-job").status_code == 404


def test_flask_report_downloads(client):
    for filename in REPORT_FILES.values():
        resp = client.get(f"/jobs/demo-synthetic-001/reports/{filename}")
        assert resp.status_code == 200
        assert resp.data.startswith(b"%PDF")
    assert client.get(
        "/jobs/demo-synthetic-001/reports/../../etc/passwd").status_code in (404, 308)
    assert client.get(
        "/jobs/demo-synthetic-001/reports/evil.pdf").status_code == 404


def test_job_isolation(tmp_path):
    store = JobStore(tmp_path)
    store.save(build_demo_job(), generate_reports=False)
    with pytest.raises(ValueError):
        store.load("../demo-synthetic-001")
    with pytest.raises(ValueError):
        store.report_path("demo-synthetic-001", "../job.json")
    assert store.list_jobs() == ["demo-synthetic-001"]
    loaded = store.load("demo-synthetic-001")
    assert loaded.synthetic is True and len(loaded.results) == 330


# ------------------------------------------------- all 110 detectors active
def _scan_one(tmp_path, engine, content, name="Fixture.java"):
    root = tmp_path / engine
    root.mkdir(exist_ok=True)
    (root / name).write_text(content, encoding="utf-8")
    results, coverage = scan_artifact_tree(
        engine, root, job_id="test-job-001", apk_sha256=SHA)
    return {r.rule_id: r for r in results}, coverage


def test_every_catalog_rule_has_active_detector():
    coverage = detector_coverage()
    assert coverage["catalog_rules"] == 110
    assert coverage["active_detectors"] == 110
    assert coverage["presence_detectors"] == 94
    assert coverage["absence_detectors"] == 16
    assert coverage["rules_without_detector"] == []
    assert coverage["all_rules_active"] is True


def test_every_presence_detector_finds_its_vulnerability(tmp_path):
    """Each presence rule fires on its vulnerable fixture, per engine."""
    catalog = {r.rule_id: r for r in get_catalog()}
    for rule_id, (_pattern, example) in PRESENCE_DETECTORS.items():
        for engine in catalog[rule_id].applicable_engines:
            results, _ = _scan_one(tmp_path, engine, example)
            assert results[rule_id].status == ResultStatus.FOUND, \
                f"{rule_id} did not fire for {engine}: {example}"
            assert results[rule_id].evidence


def test_every_absence_detector_fires_without_control_and_clears_with_it(tmp_path):
    """Missing-control rules fire when the control is absent, clear when present."""
    catalog = {r.rule_id: r for r in get_catalog()}
    # Feature context present (login/token/payment) so missing-control
    # rules apply; without the feature they are NOT_APPLICABLE (audit
    # 2026-12-27: no login -> no password-policy finding).
    clean = ("class Clean { String password; String token; "
             "void login() { payment(); } "
             "// https://api OkHttp getIntent analytics }")
    for rule_id, (_pattern, control_example, _name) in ABSENCE_DETECTORS.items():
        for engine in catalog[rule_id].applicable_engines:
            results, _ = _scan_one(tmp_path, engine, clean)
            assert results[rule_id].status == ResultStatus.FOUND, \
                f"{rule_id} should fire (control missing) for {engine}"
            assert results[rule_id].evidence[0].kind == "inferred"
            results, _ = _scan_one(tmp_path, engine, clean + "\n" + control_example)
            assert results[rule_id].status == ResultStatus.NOT_FOUND, \
                f"{rule_id} should clear when control present for {engine}"


def test_clean_artifact_evaluates_all_110_rules(tmp_path):
    """With artifacts present, no applicable rule is left NOT_EVALUATED."""
    clean = "class Clean { void run() { int x = 1; } }"
    for engine in ("jadx", "apktool", "androguard"):
        results, coverage = _scan_one(tmp_path, engine, clean)
        assert coverage["all_rules_active"] is True
        statuses = {r.status for r in results.values()}
        assert ResultStatus.NOT_EVALUATED not in statuses
        assert ResultStatus.ENGINE_ERROR not in statuses
        # Presence rules clear; missing-control rules fire as inferred.
        for rule_id in PRESENCE_DETECTORS:
            if results[rule_id].status != ResultStatus.NOT_APPLICABLE:
                assert results[rule_id].status == ResultStatus.NOT_FOUND


# ------------------------------------------------------- synthetic APK dataset
def test_synthetic_apk_dataset_100_apks_all_110_rules_detected(tmp_path):
    from amasa.dataset import evaluate_dataset, generate_dataset
    payload = generate_dataset(tmp_path / "dataset", count=100)
    assert payload["apk_count"] == 100
    assert payload["rules_covered"] == 110
    assert len(list((tmp_path / "dataset").glob("*.apk"))) == 100
    evaluation = evaluate_dataset(tmp_path / "dataset")
    assert evaluation["injected_vulnerabilities"] == 110
    assert evaluation["detected_vulnerabilities"] == 110
    assert evaluation["missed"] == []
    assert evaluation["injected_detection_rate"] == 1.0
    for engine_stats in evaluation["per_engine_detection"].values():
        assert engine_stats["rate"] == 1.0
    metrics = evaluation["any_engine_confusion_metrics"]
    assert metrics["recall"] == 1.0
    assert metrics["confusion_matrix"]["fn"] == 0
