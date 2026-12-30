"""Cloud scan (GitHub Actions RAM) — unit tests, no network."""
import io
import json
import zipfile

import pytest

from amasa import cloud_scan
from amasa.cloud_scan import (CloudScanError, import_result_zip,
                              validate_apk_url)
from amasa.demo import build_demo_job
from amasa.storage import JobStore
from amasa.web import create_app


def test_validate_apk_url_requires_https():
    assert validate_apk_url(" https://example.com/a.apk ") == \
        "https://example.com/a.apk"
    for bad in ["http://example.com/a.apk", "C:\\app.apk", "", "app.apk"]:
        with pytest.raises(CloudScanError):
            validate_apk_url(bad)


def test_token_only_from_env(monkeypatch):
    monkeypatch.delenv("AMASA_GITHUB_TOKEN", raising=False)
    assert not cloud_scan.cloud_configured()
    with pytest.raises(CloudScanError, match="AMASA_GITHUB_TOKEN"):
        cloud_scan._api("GET", "/repos/x/y")
    monkeypatch.setenv("AMASA_GITHUB_TOKEN", "test-token")
    assert cloud_scan.cloud_configured()


def test_import_result_zip_roundtrip(tmp_path):
    job = build_demo_job()
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as z:
        z.writestr("job.json", json.dumps(job.to_dict()))
        z.writestr("reports/report_jadx.pdf", b"%PDF-1.4 fake")
        z.writestr("../../evil.pdf", b"%PDF-1.4 evil")
    store = JobStore(tmp_path / "jobs")
    imported = import_result_zip(blob.getvalue(), store)
    assert imported.job_id == job.job_id
    assert store.load(job.job_id).apk_name == job.apk_name
    reports = tmp_path / "jobs" / job.job_id / "reports"
    assert (reports / "report_jadx.pdf").exists()
    assert not (reports / "evil.pdf").exists()      # whitelist: unknown PDF rejected
    assert not (tmp_path / "evil.pdf").exists()     # no traversal


def test_import_result_zip_rejects_garbage(tmp_path):
    store = JobStore(tmp_path / "jobs")
    with pytest.raises(CloudScanError):
        import_result_zip(b"not a zip", store)
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as z:
        z.writestr("readme.txt", "hi")
    with pytest.raises(CloudScanError, match="job.json"):
        import_result_zip(blob.getvalue(), store)


def test_cloud_page_and_sidebar(tmp_path, monkeypatch):
    monkeypatch.delenv("AMASA_GITHUB_TOKEN", raising=False)
    app = create_app(store_root=tmp_path / "jobs")
    client = app.test_client()
    page = client.get("/cloud")
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert "Privacy warning" in html
    assert "AMASA_GITHUB_TOKEN" in html       # setup guidance, no token
    assert "16 GB RAM" in html
    home = client.get("/").get_data(as_text=True)
    assert "/cloud" in home                   # sidebar/nav everywhere


def test_cloud_start_without_token_clean_error(tmp_path, monkeypatch):
    monkeypatch.delenv("AMASA_GITHUB_TOKEN", raising=False)
    app = create_app(store_root=tmp_path / "jobs")
    resp = app.test_client().post(
        "/api/cloud/start", json={"apk_url": "https://example.com/a.apk"})
    assert resp.status_code == 400
    assert "AMASA_GITHUB_TOKEN" in resp.get_json()["error"]


def test_workflow_file_contract():
    from pathlib import Path
    wf = (Path(__file__).resolve().parent.parent /
          ".github/workflows/cloud-scan.yml").read_text()
    assert "workflow_dispatch" in wf
    assert "apk_url" in wf and "scripts/cloud_scan.py" in wf
    assert "amasa-cloud-result" in wf
    assert "retention-days: 1" in wf
    assert "AMASA_EXTRACTION: parallel" in wf
    assert "github_pat_" not in wf and "ghp_" not in wf  # never hardcode
    # All runner processors, not just RAM (owner 2026-12-29).
    assert 'AMASA_JADX_THREADS="$(nproc)"' in wf
    assert "AMASA_APKTOOL_JOBS" in wf and "nproc" in wf


def test_cloud_uses_all_processors(monkeypatch):
    # GitHub runner: 4 CPUs / 16 GB. Without the override the plan
    # capped JADX at cpus-1 = 3 threads in parallel mode.
    from amasa.apk_scan import extraction_plan
    GB = 1024 ** 3
    plain = extraction_plan(available_bytes=16 * GB, total_bytes=16 * GB,
                            cpu_count=4,
                            environ={"AMASA_EXTRACTION": "parallel"})
    assert plain["jadx_threads"] == 3
    cloud = extraction_plan(
        available_bytes=16 * GB, total_bytes=16 * GB, cpu_count=4,
        environ={"AMASA_EXTRACTION": "parallel",
                 "AMASA_JADX_THREADS": "4"})
    assert cloud["mode"] == "parallel"
    assert cloud["jadx_threads"] == 4  # saaray 4 processors
    # Script defaults: threads = cpu_count, apktool jobs = half.
    import importlib.util
    from pathlib import Path
    for var in ("AMASA_EXTRACTION", "AMASA_JADX_THREADS",
                "AMASA_APKTOOL_JOBS"):
        monkeypatch.delenv(var, raising=False)
    spec = importlib.util.spec_from_file_location(
        "cloud_scan_script",
        Path(__file__).resolve().parent.parent / "scripts/cloud_scan.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    import os
    try:
        cfg = module.configure_cloud_env(cpu_count=4)
    finally:
        # configure_cloud_env writes os.environ directly; do not leak
        # cloud overrides into later tests (apktool -j expectations).
        for var in ("AMASA_EXTRACTION", "AMASA_JADX_THREADS",
                    "AMASA_APKTOOL_JOBS"):
            os.environ.pop(var, None)
    assert cfg == {"cpus": 4, "jadx_threads": "4", "apktool_jobs": "2",
                   "extraction": "parallel"}


def test_cloud_page_drag_drop_no_link(tmp_path, monkeypatch):
    monkeypatch.delenv("AMASA_GITHUB_TOKEN", raising=False)
    app = create_app(store_root=tmp_path / "jobs")
    html = app.test_client().get("/cloud").get_data(as_text=True)
    assert 'data-mode="cloud"' in html
    assert "Drop, Upload or Paste APK" in html
    assert "Cloud Scan Karo" in html
    assert "apk_url" not in html          # link wala scene khatam
    assert "Contents: Read and write" in html


def test_cloud_start_staged_uploads_and_cleans(tmp_path, monkeypatch):
    monkeypatch.setenv("AMASA_GITHUB_TOKEN", "test-token")
    app = create_app(store_root=tmp_path / "jobs")
    client = app.test_client()
    stage = client.post("/api/uploads/stage", data={
        "apk": (io.BytesIO(b"PK\x03\x04fake-apk"), "app.apk")},
        content_type="multipart/form-data")
    assert stage.status_code == 201
    upload_id = stage.get_json()["upload_id"]

    calls = {}

    def fake_start(apk_path, apk_name):
        calls["name"] = apk_name
        calls["size"] = apk_path.stat().st_size
        return {"run_id": 42, "status": "queued", "conclusion": None,
                "html_url": "https://github.com/x/y/actions/runs/42",
                "release_id": 7, "tag": "amasa-cloud-test",
                "apk_name": apk_name}

    monkeypatch.setattr("amasa.web.start_cloud_scan_upload", fake_start)
    resp = client.post("/api/cloud/start-staged",
                       json={"upload_id": upload_id})
    assert resp.status_code == 201
    assert resp.get_json()["run_id"] == 42
    assert calls == {"name": "app.apk", "size": 12}

    deleted = {}
    monkeypatch.setattr(
        "amasa.web.delete_temp_apk",
        lambda rid, tag: deleted.update(release_id=rid, tag=tag))
    job = build_demo_job()
    monkeypatch.setattr("amasa.web.import_cloud_result",
                        lambda run_id, store: job)
    imp = client.post("/api/cloud/import/42")
    assert imp.status_code == 201
    assert deleted == {"release_id": 7, "tag": "amasa-cloud-test"}


def test_temp_upload_permission_error_clear(monkeypatch, tmp_path):
    monkeypatch.setenv("AMASA_GITHUB_TOKEN", "test-token")

    def forbidden(method, path, body=None, accept="x"):
        raise CloudScanError(cloud_scan._permission_hint(
            403, path, "Resource not accessible"))

    monkeypatch.setattr(cloud_scan, "_api", forbidden)
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"PK fake")
    with pytest.raises(CloudScanError, match="Contents: Read and write"):
        cloud_scan.upload_temp_apk(apk, "a.apk")


def test_dashboard_and_home_have_cloud_button_under_dropzone(tmp_path):
    client = create_app(store_root=tmp_path / "jobs").test_client()
    for path in ("/", "/jobs/demo-synthetic-001"):
        html = client.get(path).get_data(as_text=True)
        assert "▶ Scan APK" in html
        assert "☁ Cloud Scan (GitHub RAM)" in html
        assert 'class="btn cloud-btn" type="button" hidden' in html
        assert "temporary copy" in html
        # cloud button sits right below the local Scan button
        assert html.index('class="btn scan-btn"') < html.index('class="btn cloud-btn"')


def test_staged_js_shows_both_buttons_and_hides_before_upload():
    from pathlib import Path
    js = Path("amasa/templates/_staged_upload.html").read_text()
    assert ".staged-upload [hidden]{display:none!important}" in js
    assert "cloudBtn.hidden=false" in js
    assert "cloudScan(wrapper,cloudBtn)" in js
    assert "/api/cloud/start-staged" in js


def test_permission_hint_says_edit_same_token_both_permissions():
    msg = cloud_scan._permission_hint(
        403, "/repos/sundas120/AMASA/actions/workflows/cloud-scan.yml/dispatches",
        "Resource not accessible by personal access token",
        accepted="actions=write")
    assert "actions=write" in msg
    assert "Naya token MAT banao" in msg
    assert "Actions: Read and write" in msg
    assert "Contents: Read and write" in msg
    assert "Only select repositories" in msg
    assert "value nahi badalti" in msg


def test_api_error_surfaces_accepted_permissions_header(monkeypatch):
    import io as _io
    import urllib.error

    monkeypatch.setenv("AMASA_GITHUB_TOKEN", "test-token")

    def boom(req, timeout=0):
        raise urllib.error.HTTPError(
            req.full_url, 403, "Forbidden",
            {"X-Accepted-GitHub-Permissions": "contents=write"},
            _io.BytesIO(b'{"message":"Resource not accessible"}'))

    monkeypatch.setattr(cloud_scan.urllib.request, "urlopen", boom)
    with pytest.raises(CloudScanError, match="contents=write"):
        cloud_scan._api("POST", "/repos/sundas120/AMASA/releases", {})


def test_missing_token_message_names_both_permissions(monkeypatch):
    monkeypatch.delenv("AMASA_GITHUB_TOKEN", raising=False)
    with pytest.raises(CloudScanError) as exc:
        cloud_scan._api("GET", "/repos/x/y")
    msg = str(exc.value)
    assert "Actions: Read and write" in msg
    assert "Contents: Read and write" in msg


def test_baseline_run_lookup_failure_prevents_dispatch(monkeypatch):
    # Regression: _latest_run_id used to swallow errors and return 0,
    # so polling could match a previous run and show its result.
    monkeypatch.setenv("AMASA_GITHUB_TOKEN", "test-token")
    calls = []

    def fake_api(method, path, body=None, accept="x"):
        calls.append((method, path))
        raise CloudScanError("runs list unavailable")

    monkeypatch.setattr(cloud_scan, "_api", fake_api)
    with pytest.raises(CloudScanError, match="runs list unavailable"):
        cloud_scan.start_cloud_scan("https://example.com/a.apk", "a.apk")
    assert calls and all(method == "GET" for method, _ in calls)
