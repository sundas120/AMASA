"""Regression tests for the 18-issue audit (2026-12-28)."""
import io
import json
import zipfile

import pytest

from amasa.apk_scan import safe_apk_filename
from amasa.engines import PRESENCE_DETECTORS, scan_artifact_tree
from amasa.models import Job
from amasa.redaction import redact_obj
from amasa.risk import compute_risk
from amasa.web import create_app

SHA = "a" * 64


def _scan(tmp_path, files, package="com.example.app"):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return scan_artifact_tree("jadx", tmp_path, job_id="test-001",
                              apk_sha256=SHA, app_package=package)


def _status(results, rule):
    return next(r.status.value for r in results if r.rule_id == rule)


# Issue 1: library exclusion before the 4000-file limit + truncation warning
def test_library_files_do_not_starve_app_code(tmp_path, monkeypatch):
    import amasa.engines as engines
    monkeypatch.setattr(engines, "_MAX_FILES", 5)
    files = {f"androidx/lib{i}/A.java": "class A {}" for i in range(20)}
    files["com/example/app/Main.java"] = \
        'Cipher.getInstance("AES/ECB/PKCS5Padding");'
    results, cov = _scan(tmp_path, files)
    assert _status(results, "AMASA-CRYPTO-001") == "FOUND"
    assert cov["library_files_skipped"] == 20
    assert cov["truncated"] is False


def test_truncation_warning_recorded(tmp_path, monkeypatch):
    import amasa.engines as engines
    monkeypatch.setattr(engines, "_MAX_FILES", 2)
    files = {f"com/example/app/F{i}.java": "class F {}" for i in range(5)}
    _results, cov = _scan(tmp_path, files)
    assert cov["truncated"] is True
    assert cov["files_truncated"] == 3
    assert "TRUNCATED" in cov["truncation_warning"]


# Issue 6: correct Android constant spelling
def test_storage_005_writeable_spelling():
    pattern, example = PRESENCE_DETECTORS["AMASA-STORAGE-005"]
    assert "MODE_WORLD_WRITEABLE" in pattern
    assert "MODE_WORLD_WRITABLE" not in pattern.replace(
        "MODE_WORLD_WRITEABLE", "")


# Issue 7: launcher activity is not a HIGH exported-activity finding
def test_launcher_not_flagged_but_exported_settings_is(tmp_path):
    manifest = """<manifest><application>
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter><action android:name="android.intent.action.MAIN"/>
      <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter></activity>
    </application></manifest>"""
    results, _ = _scan(tmp_path / "a", {"AndroidManifest.xml": manifest})
    assert _status(results, "AMASA-PLATFORM-001") == "NOT_FOUND"
    manifest2 = manifest.replace(
        "</application>",
        '<activity android:name=".Settings" android:exported="true">'
        "</activity></application>")
    results, _ = _scan(tmp_path / "b", {"AndroidManifest.xml": manifest2})
    assert _status(results, "AMASA-PLATFORM-001") == "FOUND"


# Issues 2/3: import disabled without token; bad payload 400, home stays up
def test_import_disabled_without_token(tmp_path, monkeypatch):
    monkeypatch.delenv("AMASA_API_TOKEN", raising=False)
    client = create_app(tmp_path / "s").test_client()
    assert client.post("/api/jobs", json={"x": 1}).status_code == 403
    assert client.get("/").status_code == 200


def test_import_validation_and_token(tmp_path, monkeypatch):
    monkeypatch.setenv("AMASA_API_TOKEN", "secret-token")
    client = create_app(tmp_path / "s").test_client()
    bad = client.post("/api/jobs", json={"job_id": 5},
                      headers={"X-AMASA-Token": "secret-token"})
    assert bad.status_code == 400
    assert client.get("/").status_code == 200
    no_token = client.post("/api/jobs", json={})
    assert no_token.status_code == 401


def test_job_from_dict_rejects_garbage():
    with pytest.raises(ValueError):
        Job.from_dict({"job_id": "ok-1", "apk_name": "a.apk",
                       "apk_sha256": SHA, "results": "nope"})
    with pytest.raises(ValueError):
        Job.from_dict(["not", "a", "dict"])


# Issue 4: secrets masked in API-shaped data
def test_redact_obj_masks_aws_key():
    key = "AKIA" + "A" * 16
    out = redact_obj({"evidence": [{"excerpt": f"key {key} end"}]})
    assert key not in json.dumps(out)


# Issue 13: history/API gated when token configured
def test_history_gated_with_token(tmp_path, monkeypatch):
    monkeypatch.setenv("AMASA_API_TOKEN", "secret-token")
    client = create_app(tmp_path / "s").test_client()
    assert client.get("/history").status_code == 401
    assert client.get("/api/jobs").status_code == 401
    assert client.get("/history?token=secret-token").status_code == 200


# Issue 14: Windows-safe filename
def test_safe_apk_filename():
    assert safe_apk_filename('a<b>c:d"e.apk') == "a_b_c_d_e.apk"
    assert safe_apk_filename("../../evil.apk") == "evil.apk"
    assert safe_apk_filename("") == "uploaded.apk"


# Issue 15: security headers
def test_security_headers(tmp_path):
    client = create_app(tmp_path / "s").test_client()
    resp = client.get("/healthz")
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert "frame-ancestors 'none'" in resp.headers["Content-Security-Policy"]


# Issue 9: SSVC headline capped for uncorroborated patterns
def test_ssvc_alignment_no_grade_a_act(tmp_path):
    results, _ = _scan(tmp_path, {
        "com/example/app/A.java":
            'String url = "http://api.example.org/login";'})
    job = Job(job_id="test-001", apk_name="a.apk", apk_sha256=SHA,
              results=results)
    risk = compute_risk(job)
    for f in risk["findings"]:
        if f["triage_weight"] < 0.55:
            assert f["ssvc"]["action"] != "Act"
        assert "raw_action" in f["ssvc"]


# Issue 10: dashboard says Evaluation Coverage, not compliance
def test_evaluation_coverage_label(tmp_path):
    client = create_app(tmp_path / "s").test_client()
    body = client.get("/jobs/demo-synthetic-001").data
    assert b"EVALUATION COVERAGE" in body
    assert b"COVERAGE / COMPLIANCE" not in body
