"""Drag-drop upload zone UI tests: every upload, on every page.

The native browser file control ("Choose File / No file chosen") must never
be visible: every file input lives inside a dropzone and is display:none.
"""
import re
from pathlib import Path

from amasa.web import create_app

TEMPLATES = Path(__file__).resolve().parents[1] / "amasa" / "templates"


def test_every_template_file_input_is_inside_a_hidden_dropzone():
    total_inputs = 0
    for template in sorted(TEMPLATES.glob("*.html")):
        html = template.read_text(encoding="utf-8")
        inputs = re.findall(r'<input[^>]*type="file"[^>]*>', html)
        total_inputs += len(inputs)
        if not inputs:
            continue
        # One dropzone wrapper per file input, native control force-hidden.
        assert html.count("data-dropzone") >= len(inputs), template.name
        assert ".dropzone input[type=file]{display:none!important" in html, template.name
        for tag in inputs:
            before = html[: html.index(tag)]
            assert before.rfind("data-dropzone") > before.rfind("</form>"), (
                template.name,
                tag,
            )
    # dashboard + empty + compare(v1, v2) + cloud
    assert total_inputs == 5


def test_dropzone_on_home_dashboard_and_compare(tmp_path):
    app = create_app(store_root=tmp_path / "jobs")
    client = app.test_client()
    # "/" is the empty state on a fresh store; the demo job renders the
    # post-scan dashboard (the page in the user's screenshot).
    for path in ("/", "/jobs/demo-synthetic-001", "/compare"):
        page = client.get(path)
        assert page.status_code == 200, path
        assert b"data-dropzone" in page.data, path
        assert b"Drop, Upload or Paste APK" in page.data, path
        assert b"Browse" in page.data, path
        assert b"dragover" in page.data, path
        assert b"paste" in page.data, path
        assert b"display:none!important" in page.data, path
        assert b"Choose File" not in page.data, path
        assert b"No file chosen" not in page.data, path
    compare = client.get("/compare").data
    assert compare.count(b'name="apk_v1"') == 1
    assert compare.count(b'name="apk_v2"') == 1
    assert compare.count(b"dz-file") >= 2
