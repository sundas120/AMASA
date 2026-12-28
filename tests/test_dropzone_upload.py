"""Drag-drop upload zone UI tests."""
from amasa.web import create_app


def test_dropzone_on_home_and_compare(tmp_path):
    app = create_app(store_root=tmp_path / "jobs")
    client = app.test_client()
    for path in ("/", "/compare"):
        page = client.get(path)
        assert page.status_code == 200, path
        assert b"data-dropzone" in page.data, path
        assert b"Drop, Upload or Paste APK" in page.data, path
        assert b"Browse" in page.data, path
        assert b"dragover" in page.data, path
        assert b"paste" in page.data, path
    compare = client.get("/compare").data
    assert compare.count(b'name="apk_v1"') == 1
    assert compare.count(b'name="apk_v2"') == 1
    assert compare.count(b"dz-file") >= 2
