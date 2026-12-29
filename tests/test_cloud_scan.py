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
    assert (reports / "evil.pdf").exists()          # basename only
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
