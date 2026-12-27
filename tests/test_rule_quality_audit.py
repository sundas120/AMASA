"""Rule-quality audit 2026-12-27: detectors must discriminate.

User complaint: WhatsApp/Facebook showed dozens of "vulnerabilities".
Root cause: mere-API-presence patterns + absence rules firing on every
app. These tests lock in the tightened behaviour.
"""
from amasa.catalog import catalog_metadata, detector_quality, get_catalog
from amasa.engines import scan_artifact_tree
from amasa.models import ResultStatus

SHA = "a" * 64


def _scan(tmp_path, content, name="Fixture.java", app_package=""):
    root = tmp_path / "tree"
    root.mkdir(exist_ok=True)
    (root / name).write_text(content, encoding="utf-8")
    results, cov = scan_artifact_tree(
        "androguard", root, job_id="audit-001", apk_sha256=SHA,
        app_package=app_package)
    return {r.rule_id: r for r in results}, cov


def test_quality_grades_cover_catalog():
    meta = catalog_metadata()
    assert meta["by_detector_quality"] == {
        "strong": 55, "weak": 41, "useless": 14}
    for rule in get_catalog():
        assert rule.detector_quality == detector_quality(rule.rule_id)


def test_mere_api_presence_no_longer_fires(tmp_path):
    benign = """
    SharedPreferences prefs = getSharedPreferences("settings", 0);
    prefs.edit().putString("theme", "dark").apply();
    String encoded = Base64.encodeToString(data, Base64.DEFAULT);
    class T implements X509TrustManager {
      public void checkServerTrusted(X509Certificate[] c, String a)
          throws CertificateException { if (c == null) throw new CertificateException(); }
    }
    public void onReceivedSslError(WebView v, SslErrorHandler h, SslError e) { h.cancel(); }
    DexClassLoader loader = new DexClassLoader(appPath, dir, null, parent);
    Runtime.getRuntime().exec(new String[]{"/system/bin/id"});
    String ns = "http://schemas.android.com/apk/res/android";
    String doc = "http://www.w3.org/2001/XMLSchema";
    clipboard.setPrimaryClip(ClipData.newPlainText("label", text));
    """
    results, _ = _scan(tmp_path, benign)
    for rid in ("AMASA-STORAGE-001", "AMASA-CRYPTO-013",
                "AMASA-NETWORK-004", "AMASA-NETWORK-008",
                "AMASA-CODE-005", "AMASA-CODE-002",
                "AMASA-NETWORK-001", "AMASA-STORAGE-008"):
        assert results[rid].status == ResultStatus.NOT_FOUND, rid


def test_dangerous_sink_still_fires(tmp_path):
    vuln = """
    prefs.edit().putString("password", password).apply();
    public void checkServerTrusted(X509Certificate[] c, String a) { }
    String url = "http://api.example.org/login";
    Runtime.getRuntime().exec(command);
    """
    results, _ = _scan(tmp_path, vuln)
    for rid in ("AMASA-STORAGE-001", "AMASA-NETWORK-004",
                "AMASA-NETWORK-001", "AMASA-CODE-002"):
        assert results[rid].status == ResultStatus.FOUND, rid


def test_absence_rules_need_relevant_feature(tmp_path):
    # Flashlight app: no login, no token, no payment -> no findings
    # for password policy / root detection / FLAG_SECURE.
    results, _ = _scan(tmp_path, "class Torch { void toggle() {} }")
    for rid in ("AMASA-AUTH-004", "AMASA-RESILIENCE-001",
                "AMASA-STORAGE-014", "AMASA-NETWORK-003"):
        assert results[rid].status == ResultStatus.NOT_APPLICABLE, rid
    # Banking app without controls -> findings return.
    results, _ = _scan(
        tmp_path,
        "class Bank { String password; String token; void login() {} }",
        name="Bank.java")
    assert results["AMASA-AUTH-004"].status == ResultStatus.FOUND
    assert results["AMASA-RESILIENCE-001"].status == ResultStatus.FOUND


def test_library_tree_skipped_unless_app_package(tmp_path):
    root = tmp_path / "tree"
    lib = root / "androidx" / "security"
    lib.mkdir(parents=True)
    (lib / "Lib.java").write_text(
        'Cipher.getInstance("AES/ECB/PKCS5Padding");', encoding="utf-8")
    app = root / "com" / "example" / "app"
    app.mkdir(parents=True)
    (app / "Main.java").write_text("class Main {}", encoding="utf-8")
    results, cov = scan_artifact_tree(
        "jadx", root, job_id="audit-002", apk_sha256=SHA,
        app_package="com.example.app")
    by_id = {r.rule_id: r for r in results}
    assert by_id["AMASA-CRYPTO-001"].status == ResultStatus.NOT_FOUND
    assert cov["library_files_skipped"] == 1


def test_quality_confidence(tmp_path):
    results, _ = _scan(
        tmp_path,
        'Cipher.getInstance("AES/ECB/PKCS5Padding");\n'
        '<uses-permission android:name="android.permission.READ_SMS"/>')
    assert results["AMASA-CRYPTO-001"].confidence == 0.8   # strong
    assert results["AMASA-PLATFORM-012"].confidence == 0.3  # useless
