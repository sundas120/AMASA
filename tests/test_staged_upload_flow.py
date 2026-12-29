"""Staged upload flow (user request 2026-12-29).

Selecting/dropping/pasting an APK uploads it first with progress +
speed below the dropzone, shows "Upload successfully", and only then
offers a Scan button. No redundant Upload & Scan button, and no scan
before the user clicks Scan.
"""
import io
import json
import time

from amasa.web import create_app
from tests.test_real_apk_upload import make_realistic_apk


def _stage(client, name="realapp.apk", payload=None):
    return client.post(
        "/api/uploads/stage",
        data={"apk": (io.BytesIO(make_realistic_apk() if payload is None else payload), name)},
        content_type="multipart/form-data")


def test_pages_have_staged_flow_and_no_upload_scan_button(tmp_path):
    app = create_app(store_root=tmp_path / "jobs")
    client = app.test_client()
    for path in ("/", "/jobs/demo-synthetic-001"):
        page = client.get(path)
        assert page.status_code == 200, path
        assert b"data-staged-upload" in page.data, path
        assert b"UPLOAD &amp; SCAN" not in page.data, path
        assert b"upload-progress" in page.data, path
        assert b"up-speed" in page.data, path
        assert b"MB/s" in page.data, path
        assert b"Upload successfully" in page.data, path
        assert b"Scan APK" in page.data, path
        assert b"/api/uploads/stage" in page.data, path
        # Scanning status is only a seconds counter, no long explanation.
        assert b"Scanning... '+secs+'s" in page.data, path
        assert b"parallel chal rahe hain" not in page.data, path
        assert b"Bari APK par kuch minutes" not in page.data, path
        assert b"tab open rakhein" not in page.data, path
    compare = client.get("/compare")
    assert compare.status_code == 200
    assert compare.data.count(b"data-staged-upload") >= 2
    assert b"Upload, scan and compare" not in compare.data
    assert b"Scan &amp; Compare" in compare.data
    assert b"/api/compare/staged" in compare.data
    assert b"Scanning... '+secs+'s" in compare.data
    assert b"Scanning dono APKs" not in compare.data
    assert b"Bari APKs par kuch minutes" not in compare.data
    assert b"tab open rakhein" not in compare.data


def test_stage_uploads_without_scanning_then_scan_consumes(tmp_path):
    root = tmp_path / "jobs"
    app = create_app(store_root=root)
    client = app.test_client()
    resp = _stage(client)
    assert resp.status_code == 201
    data = resp.get_json()
    assert data["status"] == "uploaded"
    assert data["message"] == "Upload successfully"
    assert data["apk_name"] == "realapp.apk"
    assert data["size"] > 0
    upload_id = data["upload_id"]
    # Staged only: no scan job was created yet (demo seed aside).
    jobs = client.get("/api/jobs").get_json()["jobs"]
    assert jobs == ["demo-synthetic-001"]
    assert (root / "_staged_uploads" / f"{upload_id}.apk").is_file()

    scan = client.post(f"/api/uploads/{upload_id}/scan")
    assert scan.status_code == 201
    body = scan.get_json()
    assert body["found_results"] > 0
    assert body["dashboard"] == f"/jobs/{body['job_id']}"
    assert client.get(body["dashboard"]).status_code == 200
    # Consumed: staged files gone, second scan is a clean 404.
    assert not (root / "_staged_uploads" / f"{upload_id}.apk").exists()
    again = client.post(f"/api/uploads/{upload_id}/scan")
    assert again.status_code == 404
    assert "upload" in again.get_json()["error"].lower()


def test_stage_rejects_bad_files_cleanly(tmp_path, monkeypatch):
    import amasa.web as web
    app = create_app(store_root=tmp_path / "jobs")
    client = app.test_client()
    assert _stage(client, name="notes.txt").status_code == 400
    assert _stage(client, payload=b"").status_code == 400
    monkeypatch.setattr(web, "MAX_APK_BYTES", 1024)
    big = _stage(client, payload=b"PK\x03\x04" + b"\x00" * 4096)
    assert big.status_code == 413
    assert "200 MB" in big.get_json()["error"]


def test_expired_and_unknown_staged_uploads_are_404(tmp_path):
    root = tmp_path / "jobs"
    app = create_app(store_root=root)
    client = app.test_client()
    assert client.post("/api/uploads/nope-nope-nope/scan").status_code == 404
    assert client.post("/api/uploads/..%2F..%2Fetc/scan").status_code == 404
    upload_id = _stage(client).get_json()["upload_id"]
    meta_path = root / "_staged_uploads" / f"{upload_id}.json"
    meta = json.loads(meta_path.read_text())
    meta["created_at"] = time.time() - 7200
    meta_path.write_text(json.dumps(meta))
    resp = client.post(f"/api/uploads/{upload_id}/scan")
    assert resp.status_code == 404
    assert "expired" in resp.get_json()["error"].lower()
    assert not (root / "_staged_uploads" / f"{upload_id}.apk").exists()


def test_compare_staged_scans_both_and_redirects(tmp_path):
    root = tmp_path / "jobs"
    app = create_app(store_root=root)
    client = app.test_client()
    old_id = _stage(client, name="v1.apk").get_json()["upload_id"]
    new_id = _stage(client, name="v2.apk").get_json()["upload_id"]
    # Same staged id twice / missing ids are clean 400s.
    assert client.post("/api/compare/staged", json={
        "old_upload_id": old_id, "new_upload_id": old_id}).status_code == 400
    assert client.post("/api/compare/staged", json={}).status_code == 400
    resp = client.post("/api/compare/staged", json={
        "old_upload_id": old_id, "new_upload_id": new_id})
    assert resp.status_code == 201
    body = resp.get_json()
    assert body["verdict"] == "unchanged"  # identical APK both sides
    assert client.get(body["compare_url"]).status_code == 200
    assert not list((root / "_staged_uploads").glob("*.apk"))


def test_staged_endpoints_respect_token(tmp_path, monkeypatch):
    monkeypatch.setenv("AMASA_API_TOKEN", "secret-token")
    app = create_app(store_root=tmp_path / "jobs")
    client = app.test_client()
    assert _stage(client).status_code == 401
    resp = client.post(
        "/api/uploads/stage",
        data={"apk": (io.BytesIO(make_realistic_apk()), "realapp.apk")},
        content_type="multipart/form-data",
        headers={"X-AMASA-Token": "secret-token"})
    assert resp.status_code == 201
    upload_id = resp.get_json()["upload_id"]
    assert client.post(f"/api/uploads/{upload_id}/scan").status_code == 401
