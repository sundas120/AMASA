"""Compare Builds tests. All fixtures are synthetic and labelled so."""
import hashlib
import io
import json
import zipfile

import pytest

from amasa.catalog import get_catalog
from amasa.compare import (Comparison, compare_jobs, comparison_pdf_bytes,
                           make_compare_id, validate_compare_id)
from amasa.models import EngineResult, Evidence, Job, ResultStatus
from amasa.storage import ComparisonStore, JobStore
from amasa.web import create_app

CATALOG = {r.rule_id: r for r in get_catalog()}
# Rules applicable to all three engines (for agreement tests).
ALL_ENGINE = [r.rule_id for r in get_catalog()
              if set(r.applicable_engines) == {"jadx", "apktool", "androguard"}]


def _sha(seed: str) -> str:
    return hashlib.sha256(seed.encode()).hexdigest()


def make_job(job_id, statuses, package="com.example.app", sha_seed=None,
             raw=None, created="2026-12-28T00:00:00+00:00"):
    """statuses: {(engine, rule_id): status}; missing = NOT_FOUND for
    every applicable catalog rule."""
    sha = _sha(sha_seed or job_id)
    results = []
    for rule in get_catalog():
        for engine in rule.applicable_engines:
            status = statuses.get((engine, rule.rule_id),
                                  ResultStatus.NOT_FOUND)
            evidence = [Evidence(reference="App.java:10",
                                 location="App.java")] \
                if status == ResultStatus.FOUND else []
            results.append(EngineResult(
                job_id=job_id, apk_sha256=sha, engine=engine,
                engine_version="synthetic-test", rule_id=rule.rule_id,
                status=status, evidence=evidence,
                error="" if status in (ResultStatus.FOUND,
                                       ResultStatus.NOT_FOUND)
                else f"{status.value} in synthetic fixture"))
    return Job(job_id=job_id, apk_name=f"{job_id}.apk", apk_sha256=sha,
               package=package, synthetic=True, created_at=created,
               results=results, raw_outputs=raw or {})


def found_all(rule_id):
    return {(e, rule_id): ResultStatus.FOUND
            for e in ("jadx", "apktool", "androguard")}


def test_new_fixed_persistent_per_engine():
    rule_new, rule_fixed, rule_pers = ALL_ENGINE[0], ALL_ENGINE[1], ALL_ENGINE[2]
    old = make_job("cmp-old-1", {**found_all(rule_fixed),
                                 **found_all(rule_pers)})
    new = make_job("cmp-new-1", {**found_all(rule_new),
                                 **found_all(rule_pers)})
    c = compare_jobs(old, new).to_dict()
    for engine in ("jadx", "apktool", "androguard"):
        eng = c["engines"][engine]
        assert [e["rule_id"] for e in eng["new"]] == [rule_new]
        assert [e["rule_id"] for e in eng["fixed"]] == [rule_fixed]
        assert [e["rule_id"] for e in eng["persistent"]] == [rule_pers]
    assert [e["rule_id"] for e in c["correlation"]["new_findings"]] == [rule_new]
    assert [e["rule_id"] for e in c["correlation"]["fixed_findings"]] == [rule_fixed]
    assert [e["rule_id"] for e in c["correlation"]["persistent_findings"]] == [rule_pers]


def test_not_evaluated_never_new_and_engine_error_never_fixed():
    rule_a, rule_b = ALL_ENGINE[0], ALL_ENGINE[1]
    old = make_job("cmp-old-2", {
        ("jadx", rule_a): ResultStatus.NOT_EVALUATED,
        **found_all(rule_b),
        ("jadx", rule_b): ResultStatus.FOUND})
    new = make_job("cmp-new-2", {
        ("jadx", rule_a): ResultStatus.FOUND,
        ("jadx", rule_b): ResultStatus.ENGINE_ERROR})
    c = compare_jobs(old, new).to_dict()
    jadx = c["engines"]["jadx"]
    assert rule_a not in [e["rule_id"] for e in jadx["new"]]
    assert rule_b not in [e["rule_id"] for e in jadx["fixed"]]
    nc = {e["rule_id"]: e for e in jadx["not_comparable"]}
    assert "NOT_EVALUATED in v1" in nc[rule_a]["reason"]
    assert "ENGINE_ERROR in v2" in nc[rule_b]["reason"]


def test_agreement_change_single_to_agreement_3():
    rule = ALL_ENGINE[0]
    old = make_job("cmp-old-3", {("androguard", rule): ResultStatus.FOUND})
    new = make_job("cmp-new-3", found_all(rule))
    c = compare_jobs(old, new).to_dict()
    changed = c["correlation"]["agreement_changed"]
    assert [e["rule_id"] for e in changed] == [rule]
    assert changed[0]["agreement_v1"] == "SINGLE_ENGINE"
    assert changed[0]["agreement_v2"] == "AGREEMENT_3"
    assert c["correlation"]["agreement_counts"]["v2"]["AGREEMENT_3"] == 1


def test_risk_delta_and_none_when_missing():
    raw_old = {"risk_engine": {"adjusted_risk_score": 40.0,
                               "adjusted_health": 80,
                               "max_amasa_index": 70.0}}
    raw_new = {"risk_engine": {"adjusted_risk_score": 55.5,
                               "adjusted_health": 65,
                               "max_amasa_index": 82.5}}
    c = compare_jobs(make_job("cmp-old-4", {}, raw=raw_old),
                     make_job("cmp-new-4", {}, raw=raw_new)).to_dict()
    assert c["risk"]["delta"] == {"adjusted_risk": 15.5, "health": -15.0,
                                  "amasa_index_top": 12.5}
    assert c["risk"]["v1"]["grade"] == "B+"
    missing = compare_jobs(make_job("cmp-old-5", {}),
                           make_job("cmp-new-5", {}, raw=raw_new)).to_dict()
    assert missing["risk"]["v1"]["adjusted_risk"] is None
    assert missing["risk"]["delta"]["adjusted_risk"] is None


def _critical_rule():
    return next(r.rule_id for r in get_catalog()
                if r.severity == "CRITICAL"
                and set(r.applicable_engines)
                == {"jadx", "apktool", "androguard"})


def test_verdict_all_four_outcomes():
    crit = _critical_rule()
    other = next(r for r in ALL_ENGINE if r != crit)
    # regressed: new CRITICAL at AGREEMENT_3
    c = compare_jobs(make_job("v-old-1", {}),
                     make_job("v-new-1", found_all(crit))).to_dict()
    assert c["verdict"] == "regressed"
    # improved: only fixes
    c = compare_jobs(make_job("v-old-2", found_all(other)),
                     make_job("v-new-2", {})).to_dict()
    assert c["verdict"] == "improved"
    # mixed: new (single engine, non-critical trigger avoided) + fixed
    low = next(r.rule_id for r in get_catalog()
               if r.severity in ("LOW", "MEDIUM")
               and set(r.applicable_engines)
               == {"jadx", "apktool", "androguard"})
    c = compare_jobs(
        make_job("v-old-3", found_all(other)),
        make_job("v-new-3", {("androguard", low): ResultStatus.FOUND})
    ).to_dict()
    assert c["verdict"] == "mixed"
    # unchanged
    c = compare_jobs(make_job("v-old-4", {}),
                     make_job("v-new-4", {})).to_dict()
    assert c["verdict"] == "unchanged"
    assert "Verdict rule" in c["verdict_rule"]


def test_warnings_package_identical_catalog():
    old = make_job("w-old-1", {}, package="com.example.one",
                   sha_seed="same", raw={"catalog_version": "1.0.0"})
    new = make_job("w-new-1", {}, package="com.example.two",
                   sha_seed="same", raw={"catalog_version": "1.1.0"})
    c = compare_jobs(old, new).to_dict()
    joined = " ".join(c["warnings"])
    assert "different packages" in joined
    assert "identical APK" in joined
    assert "different catalog versions" in joined


def test_compare_id_validation_rejects_traversal(tmp_path):
    with pytest.raises(ValueError):
        validate_compare_id("../etc/passwd")
    store = ComparisonStore(tmp_path)
    with pytest.raises(ValueError):
        store.load("../../job.json")
    cid = make_compare_id("job-a", "job-b")
    assert validate_compare_id(cid) == cid


def test_deterministic_json_and_pdf():
    rule = ALL_ENGINE[0]
    old = make_job("d-old-1", found_all(rule))
    new = make_job("d-new-1", {})
    first = compare_jobs(old, new)
    second = compare_jobs(old, new)
    assert json.dumps(first.to_dict(), sort_keys=True) == \
        json.dumps(second.to_dict(), sort_keys=True)
    assert comparison_pdf_bytes(first) == comparison_pdf_bytes(second)
    assert comparison_pdf_bytes(first).startswith(b"%PDF")


def test_storage_roundtrip_and_redaction(tmp_path):
    rule = ALL_ENGINE[0]
    old = make_job("s-old-1", {})
    new = make_job("s-new-1", found_all(rule))
    # Inject a secret into evidence; stored compare must mask it.
    for r in new.results:
        if r.status == ResultStatus.FOUND:
            r.evidence[0].reference = "AKIA1234567890ABCDEF"
    store = ComparisonStore(tmp_path)
    comparison = compare_jobs(old, new)
    store.save(comparison)
    loaded = store.load(comparison.compare_id)
    assert loaded.compare_id == comparison.compare_id
    raw = (tmp_path / "comparisons" / comparison.compare_id
           / "compare.json").read_text()
    assert "AKIA1234567890ABCDEF" not in raw
    assert store.report_path(comparison.compare_id).exists()


def _tiny_apk(package_marker: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("AndroidManifest.xml", package_marker)
        z.writestr("classes.dex", b"dex\n035\x00" + package_marker)
    return buf.getvalue()


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.delenv("AMASA_API_TOKEN", raising=False)
    app = create_app(tmp_path / "store")
    app.config["TESTING"] = True
    store = JobStore(tmp_path / "store")
    rule = ALL_ENGINE[0]
    store.save(make_job("web-old-1", found_all(rule),
                        created="2026-12-27T00:00:00+00:00"),
               generate_reports=False)
    store.save(make_job("web-new-1", {},
                        created="2026-12-28T00:00:00+00:00"),
               generate_reports=False)
    return app.test_client()


def test_web_compare_flow(client):
    page = client.get("/compare")
    assert page.status_code == 200
    assert b"Compare Builds" in page.data
    assert b"synthetic" in page.data  # demo/synthetic jobs labelled

    resp = client.post("/compare", data={"old_job": "web-old-1",
                                         "new_job": "web-new-1"})
    assert resp.status_code == 302
    result_url = resp.headers["Location"]
    result = client.get(result_url)
    assert result.status_code == 200
    assert b"Correlation diff" in result.data
    assert b"JADX diff" in result.data
    assert b"Permissions" in result.data
    assert b"improved" in result.data

    compare_id = result_url.rstrip("/").split("/")[-1]
    pdf = client.get(f"/compare/{compare_id}/report_compare.pdf")
    assert pdf.status_code == 200
    assert pdf.content_type.startswith("application/pdf")
    assert pdf.data.startswith(b"%PDF")

    api = client.get("/api/compare?old=web-old-1&new=web-new-1")
    assert api.status_code == 200
    assert api.get_json()["compare_id"] == compare_id
    stored = client.get(f"/api/compare/{compare_id}")
    assert stored.status_code == 200
    assert stored.get_json()["verdict"] == "improved"


def test_web_compare_errors(client):
    assert client.post("/compare", data={"old_job": "web-old-1",
                                         "new_job": "web-old-1"}
                       ).status_code == 400
    assert client.post("/compare", data={"old_job": "no-such-job",
                                         "new_job": "web-new-1"}
                       ).status_code == 404
    assert client.get("/compare/cmp-0000000000000000").status_code == 404
    assert client.get("/api/compare?old=web-old-1").status_code == 400


def test_web_compare_two_uploads(client):
    resp = client.post("/compare", data={
        "apk_v1": (io.BytesIO(_tiny_apk(b"com.example.v1")), "v1.apk"),
        "apk_v2": (io.BytesIO(_tiny_apk(b"com.example.v2 longer")), "v2.apk"),
    }, content_type="multipart/form-data")
    assert resp.status_code == 302
    assert "/compare/cmp-" in resp.headers["Location"]


def test_web_compare_same_apk_both_uploads(client):
    apk = _tiny_apk(b"com.example.same")
    resp = client.post("/compare", data={
        "apk_v1": (io.BytesIO(apk), "old.apk"),
        "apk_v2": (io.BytesIO(apk), "new.apk"),
    }, content_type="multipart/form-data")
    assert resp.status_code == 302
    compare_id = resp.headers["Location"].rstrip("/").split("/")[-1]
    result = client.get(resp.headers["Location"])
    assert result.status_code == 200
    assert b"identical APK" in result.data
    assert b"unchanged" in result.data
    data = client.get(f"/api/compare/{compare_id}").get_json()
    assert data["verdict"] == "unchanged"
    assert any("identical APK" in w for w in data["warnings"])
    corr = data["correlation"]
    assert corr["new_findings"] == []
    assert corr["fixed_findings"] == []
    assert data["risk"]["delta"]["adjusted_risk"] == 0
    assert data["risk"]["delta"]["health"] == 0


def test_web_compare_token_behaviour(client, monkeypatch):
    monkeypatch.setenv("AMASA_API_TOKEN", "secret-token")
    assert client.get("/compare").status_code == 401
    assert client.get("/api/compare?old=web-old-1&new=web-new-1"
                      ).status_code == 401
    ok = client.get("/compare", headers={"X-AMASA-Token": "secret-token"})
    assert ok.status_code == 200


def test_sidebar_link_on_every_page(client):
    for path in ("/", "/history", "/catalog", "/compare",
                 "/jobs/web-old-1", "/jobs/web-old-1/engines",
                 "/jobs/web-old-1/correlation"):
        resp = client.get(path)
        assert resp.status_code == 200, path
        assert b"Compare Builds" in resp.data, path
    history = client.get("/history")
    assert b"Compare selected" in history.data
    assert b'name="selected"' in history.data
