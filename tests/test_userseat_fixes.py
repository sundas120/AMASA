"""User-seat regressions (2026-12-27 manual AndroGoat upload):

1. Package was reported as ``androidx.startup`` (first package-shaped
   string in the manifest pool) instead of the app package.
2. Dashboard showed synthetic demo components/permissions
   (24 activities, READ_SMS...) on real scans.
"""
import io
import struct
import zipfile

from amasa.apk_scan import analyze_apk, parse_binary_manifest
from amasa.web import create_app, dashboard_context


def _axml(elements):
    """Minimal binary AndroidManifest.xml (UTF-8 string pool).

    elements: list of (name, {attr: value}) start elements.
    """
    strings = []

    def idx(s):
        if s not in strings:
            strings.append(s)
        return strings.index(s)

    # Library package deliberately first in the pool, like real APKs.
    idx("androidx.startup")
    for name, attrs in elements:
        idx(name)
        for k, v in attrs.items():
            idx(k)
            idx(v)
    pool_data, offsets = b"", []
    for s in strings:
        offsets.append(len(pool_data))
        raw = s.encode()
        pool_data += bytes([len(s), len(raw)]) + raw + b"\x00"
    pool_data += b"\x00" * (-len(pool_data) % 4)
    header_size = 28 + 4 * len(strings)
    pool = struct.pack("<HHIIIII", 0x0001, 28, header_size + len(pool_data),
                       len(strings), 0, 0x100, header_size) \
        + struct.pack("<I", 0) \
        + b"".join(struct.pack("<I", o) for o in offsets) + pool_data
    body = b""
    for name, attrs in elements:
        attr_bytes = b"".join(
            struct.pack("<IIIHBBI", 0xFFFFFFFF, idx(k), idx(v),
                        8, 0, 0x03, idx(v))
            for k, v in attrs.items())
        size = 36 + len(attr_bytes)
        body += struct.pack("<HHI", 0x0102, 16, size) \
            + struct.pack("<II", 0, 0xFFFFFFFF) \
            + struct.pack("<IIHHHHHH", 0xFFFFFFFF, idx(name),
                          20, 20, len(attrs), 0, 0, 0) + attr_bytes
    total = 8 + len(pool) + len(body)
    return struct.pack("<HHI", 0x0003, 8, total) + pool + body


MANIFEST = _axml([
    ("manifest", {"package": "owasp.sat.agoat"}),
    ("uses-permission", {"name": "android.permission.CAMERA"}),
    ("uses-permission", {"name": "android.permission.INTERNET"}),
    ("application", {}),
    ("activity", {"name": ".MainActivity"}),
    ("activity", {"name": ".SecondActivity"}),
    ("activity-alias", {"name": ".Alias"}),
    ("service", {"name": ".Svc"}),
    ("receiver", {"name": ".Recv"}),
    ("provider", {"name": ".Prov"}),
])


def _apk(manifest=MANIFEST):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 64
                    + b"Lcom/example/MainActivity;\x00")
    return buf.getvalue()


def test_parse_binary_manifest_package_components_permissions():
    parsed = parse_binary_manifest(MANIFEST)
    assert parsed["package"] == "owasp.sat.agoat"
    assert parsed["components"] == {"Activities": 3, "Services": 1,
                                    "Receivers": 1, "Providers": 1}
    assert parsed["permissions"] == ["android.permission.CAMERA",
                                     "android.permission.INTERNET"]
    assert parse_binary_manifest(b"not axml") == {}
    assert parse_binary_manifest(b"") == {}


def test_analyze_apk_uses_manifest_package_not_library_string():
    job = analyze_apk(_apk(), "androgoat-like.apk")
    assert job.package == "owasp.sat.agoat"  # not androidx.startup
    assert job.raw_outputs["components"]["Activities"] == 3
    assert "android.permission.CAMERA" in job.raw_outputs["permissions"]


def test_dashboard_real_job_shows_real_not_demo_surface(tmp_path):
    app = create_app(store_root=tmp_path)
    client = app.test_client()
    resp = client.post(
        "/api/jobs/upload",
        data={"apk": (io.BytesIO(_apk()), "androgoat-like.apk")},
        content_type="multipart/form-data")
    assert resp.status_code == 201
    assert resp.get_json()["package"] == "owasp.sat.agoat"
    html = client.get(resp.get_json()["dashboard"]).data.decode()
    assert "owasp.sat.agoat" in html
    assert "Activities 3" in html
    assert "CAMERA" in html
    # Demo attack surface must not leak into a real scan.
    assert "Activities 24" not in html
    assert "READ_SMS" not in html
    assert "ACCESS_FINE_LOCATION" not in html
    # Engines that did not run must not show a completed pipeline step.
    import shutil
    if shutil.which("jadx") is None:
        assert "JADX<br>NOT EVALUATED" in html


def test_dashboard_context_old_job_without_components_is_honest():
    job = analyze_apk(_apk(), "x.apk")
    job.raw_outputs.pop("components", None)
    job.raw_outputs["permissions"] = []
    ctx = dashboard_context(job)
    assert ctx["components"] is None
    assert ctx["permissions"] == []
