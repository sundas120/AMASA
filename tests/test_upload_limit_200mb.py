"""200 MB upload cap: clean 413, never 500 (user report 2026-12-29)."""
import io
import zipfile

import pytest

from amasa.apk_scan import MAX_APK_BYTES, ApkTooLargeError, analyze_apk_file
from amasa.web import create_app
from tests.test_real_apk_upload import make_realistic_apk


def test_limit_is_200mb():
    assert MAX_APK_BYTES == 200 * 1024 * 1024


def test_analyze_file_rejects_sparse_over_200mb(tmp_path):
    big = tmp_path / "big.apk"
    with big.open("wb") as fh:  # sparse: no real 200 MB written
        fh.seek(MAX_APK_BYTES)  # size = limit + 1
        fh.write(b"\x00")
    with pytest.raises(ApkTooLargeError, match="200 MB"):
        analyze_apk_file(big, "big.apk")


def test_upload_over_limit_is_413_not_500(tmp_path, monkeypatch):
    # Shrink the cap in the web layer so the test stays tiny; the real
    # 200 MB value is asserted above and via the sparse-file test.
    import amasa.web as web
    monkeypatch.setattr(web, "MAX_APK_BYTES", 1024)
    app = create_app(store_root=tmp_path)
    client = app.test_client()
    payload = b"PK\x03\x04" + b"\x00" * 4096
    resp = client.post(
        "/upload",
        data={"apk": (io.BytesIO(payload), "big.apk")},
        content_type="multipart/form-data")
    assert resp.status_code == 413
    assert b"200 MB" in resp.data
    resp = client.post(
        "/api/jobs/upload",
        data={"apk": (io.BytesIO(payload), "big.apk")},
        content_type="multipart/form-data")
    assert resp.status_code == 413
    assert resp.get_json()["max_upload_mb"] == 200


def test_corrupt_apk_is_400_not_500(tmp_path):
    app = create_app(store_root=tmp_path)
    client = app.test_client()
    resp = client.post(
        "/upload",
        data={"apk": (io.BytesIO(b"not a zip" * 100), "bad.apk")},
        content_type="multipart/form-data")
    assert resp.status_code == 400
    # ZIP without manifest/dex is also a clean 400.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("hello.txt", "hi")
    resp = client.post(
        "/api/jobs/upload",
        data={"apk": (io.BytesIO(buf.getvalue()), "bad.apk")},
        content_type="multipart/form-data")
    assert resp.status_code == 400


def test_normal_apk_still_uploads_and_health_reports_limit(tmp_path):
    app = create_app(store_root=tmp_path)
    client = app.test_client()
    health = client.get("/healthz").get_json()
    assert health["max_upload_mb"] == 200
    assert health["extraction"] in ("parallel", "sequential")
    assert health["extraction_detail"]["mode"] == health["extraction"]
    resp = client.post(
        "/api/jobs/upload",
        data={"apk": (io.BytesIO(make_realistic_apk()), "realapp.apk")},
        content_type="multipart/form-data")
    assert resp.status_code == 201
    assert resp.get_json()["found_results"] > 0
    assert b"max 200 MB" in client.get("/").data
