"""Real-APK upload path: binary DEX/manifest strings, honest engines."""
import io
import shutil
import zipfile

import pytest

from amasa.apk_scan import analyze_apk, extract_strings
from amasa.models import ResultStatus
from amasa.web import create_app


def make_realistic_apk() -> bytes:
    """APK-shaped ZIP with binary DEX + binary (UTF-16) manifest strings."""
    dex = (b"dex\n035\x00" + b"\x00" * 64
           + b"Lcom/example/realapp/MainActivity;\x00"
           + b"AES/ECB/PKCS5Padding\x00"
           + b"http://insecure.example.com/api\x00"
           + b"getSharedPreferences\x00"
           + b"Landroid/telephony/SmsManager;\x00sendTextMessage\x00")
    manifest_strings = ["com.example.realapp",
                        "android.permission.SEND_SMS",
                        "android.permission.INTERNET",
                        "android:debuggable", "true"]
    manifest = b"\x03\x00\x08\x00" + b"".join(
        s.encode("utf-16-le") + b"\x00\x00" for s in manifest_strings)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("classes.dex", dex)
        zf.writestr("assets/config.json",
                    '{"api_key": "hardcoded-secret-value-123"}')
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
    return buf.getvalue()


def test_extract_strings_ascii_and_utf16():
    strings = extract_strings(b"\x00AES/ECB\x00\x00\x00"
                              + "hello".encode("utf-16-le"))
    assert "AES/ECB" in strings and "hello" in strings


def test_analyze_real_apk_finds_planted_issues():
    job = analyze_apk(make_realistic_apk(), "realapp.apk")
    assert job.synthetic is False
    assert job.package == "com.example.realapp"
    assert "android.permission.SEND_SMS" in job.raw_outputs["permissions"]
    andro_found = {r.rule_id for r in job.results_for("androguard")
                   if r.status == ResultStatus.FOUND}
    assert "AMASA-CRYPTO-001" in andro_found      # AES/ECB in DEX strings
    assert len(job.results) == 330                # 110 rules x 3 engines


def test_missing_engines_are_not_evaluated_never_not_found():
    job = analyze_apk(make_realistic_apk(), "realapp.apk")
    for engine in ("jadx", "apktool"):
        if shutil.which(engine) is None:
            statuses = {r.status for r in job.results_for(engine)}
            assert ResultStatus.NOT_EVALUATED in statuses
            assert ResultStatus.NOT_FOUND not in statuses
            assert "unavailable" in job.engine_versions[engine]


def test_rejects_non_apk():
    with pytest.raises(ValueError):
        analyze_apk(b"not a zip at all", "x.apk")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("hello.txt", "hi")
    with pytest.raises(ValueError):
        analyze_apk(buf.getvalue(), "x.apk")


def test_upload_route_end_to_end(tmp_path):
    app = create_app(store_root=tmp_path)
    client = app.test_client()
    resp = client.post(
        "/api/jobs/upload",
        data={"apk": (io.BytesIO(make_realistic_apk()), "realapp.apk")},
        content_type="multipart/form-data")
    assert resp.status_code == 201
    payload = resp.get_json()
    assert payload["found_results"] > 0
    assert client.get(payload["dashboard"]).status_code == 200
    for report in payload["reports"]:
        pdf = client.get(f"/jobs/{payload['job_id']}/reports/{report}")
        assert pdf.status_code == 200
        assert pdf.data.startswith(b"%PDF")
    # Browser form redirects to the new job dashboard.
    resp = client.post(
        "/upload",
        data={"apk": (io.BytesIO(make_realistic_apk()), "realapp.apk")},
        content_type="multipart/form-data")
    assert resp.status_code == 302
    assert "/jobs/scan-" in resp.headers["Location"]
    # Dashboard shows the upload form.
    assert b"Drop, Upload or Paste APK" in client.get("/").data
