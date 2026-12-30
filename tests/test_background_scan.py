"""Background scanning (owner report 2026-12-30).

Scanning par laga kar dusray page par jane se scan end ho jati thi,
because the scan ran inside the browser request. Now local, compare
and cloud scans run as server-side jobs: starting returns immediately,
navigation does not cancel, every page shows a banner with elapsed
seconds, and the result link appears when done.
"""
import io
import time

import amasa.web as web
from amasa.web import create_app
from tests.test_real_apk_upload import make_realistic_apk


def _stage(client, name="realapp.apk"):
    resp = client.post(
        "/api/uploads/stage",
        data={"apk": (io.BytesIO(make_realistic_apk()), name)},
        content_type="multipart/form-data")
    assert resp.status_code == 201
    return resp.get_json()["upload_id"]


def _wait_done(client, scan_id, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        data = client.get(f"/api/scans/{scan_id}").get_json()
        if data["status"] in ("completed", "failed"):
            return data
        time.sleep(0.1)
    raise AssertionError("background scan did not finish")


def test_local_scan_survives_page_navigation(tmp_path, monkeypatch):
    real_analyze = web.analyze_apk_file

    def slow_analyze(*args, **kwargs):
        time.sleep(1.5)  # scan still running while user navigates
        return real_analyze(*args, **kwargs)

    monkeypatch.setattr(web, "analyze_apk_file", slow_analyze)
    app = create_app(store_root=tmp_path / "jobs")
    client = app.test_client()
    upload_id = _stage(client)
    started = time.time()
    resp = client.post(f"/api/uploads/{upload_id}/scan?background=1")
    assert resp.status_code == 202
    assert time.time() - started < 1.0  # returns immediately
    scan_id = resp.get_json()["scan_id"]
    assert resp.get_json()["status"] == "running"

    # Simulate navigation: other pages load, banner present, scan
    # still running server-side.
    for path in ("/history", "/catalog", "/compare", "/cloud"):
        page = client.get(path)
        assert page.status_code == 200, path
        assert b"amasa-scan-banner" in page.data, path
        assert b"/api/scans/active" in page.data, path
    active = client.get("/api/scans/active").get_json()["scans"]
    assert active[0]["scan_id"] == scan_id
    assert active[0]["status"] == "running"
    assert "elapsed_seconds" in active[0]

    done = _wait_done(client, scan_id)
    assert done["status"] == "completed", done
    assert done["dashboard"].startswith("/jobs/")
    assert client.get(done["dashboard"]).status_code == 200
    # Banner data still offers the result after completion.
    active = client.get("/api/scans/active").get_json()["scans"]
    assert active[0]["status"] == "completed"
    assert active[0]["dashboard"] == done["dashboard"]


def test_compare_background_scan(tmp_path):
    app = create_app(store_root=tmp_path / "jobs")
    client = app.test_client()
    old_id = _stage(client, "v1.apk")
    new_id = _stage(client, "v2.apk")
    resp = client.post("/api/compare/staged", json={
        "old_upload_id": old_id, "new_upload_id": new_id,
        "background": True})
    assert resp.status_code == 202
    done = _wait_done(client, resp.get_json()["scan_id"])
    assert done["status"] == "completed", done
    assert done["compare_url"].startswith("/compare/")
    assert client.get(done["compare_url"]).status_code == 200


def test_cloud_background_scan_imports_and_cleans(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(
        web, "start_cloud_scan_upload",
        lambda path, name: {"run_id": 42, "release_id": 7,
                            "tag": "amasa-cloud-x",
                            "html_url": "https://example.invalid/run"})
    monkeypatch.setattr(
        web, "cloud_scan_status",
        lambda run_id: {"status": "completed", "conclusion": "success"})

    class FakeJob:
        job_id = "scan-cloudtest"
        apk_name = "realapp.apk"

    def fake_import(run_id, store):
        calls.append(("import", run_id))
        return FakeJob()

    monkeypatch.setattr(web, "import_cloud_result", fake_import)
    monkeypatch.setattr(
        web, "delete_temp_apk",
        lambda release_id, tag: calls.append(("delete", release_id, tag)))
    app = create_app(store_root=tmp_path / "jobs")
    client = app.test_client()
    upload_id = _stage(client)
    resp = client.post("/api/cloud/start-staged", json={
        "upload_id": upload_id, "background": True})
    assert resp.status_code == 202
    # Navigate away while it runs.
    assert client.get("/history").status_code == 200
    done = _wait_done(client, resp.get_json()["scan_id"])
    assert done["status"] == "completed", done
    assert done["dashboard"] == "/jobs/scan-cloudtest"
    assert ("import", 42) in calls
    assert ("delete", 7, "amasa-cloud-x") in calls


def test_background_scan_failure_is_reported_not_lost(tmp_path):
    app = create_app(store_root=tmp_path / "jobs")
    client = app.test_client()
    resp = client.post(
        "/api/uploads/stage",
        data={"apk": (io.BytesIO(b"not a zip at all"), "bad.apk")},
        content_type="multipart/form-data")
    upload_id = resp.get_json()["upload_id"]
    resp = client.post(f"/api/uploads/{upload_id}/scan?background=1")
    assert resp.status_code == 202
    done = _wait_done(client, resp.get_json()["scan_id"])
    assert done["status"] == "failed"
    assert done["error"]


def test_ui_uses_background_scans_everywhere(tmp_path):
    app = create_app(store_root=tmp_path / "jobs")
    client = app.test_client()
    home = client.get("/").data
    assert b"scan?background=1" in home
    assert b"background:true" in home  # cloud button
    assert b"pollScanJob" in home
    assert b"amasa-scan-banner" in home
    compare = client.get("/compare").data
    assert b"background:true" in compare
    assert b"amasa-scan-banner" in compare
