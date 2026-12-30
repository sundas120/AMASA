"""Web/frontend audit fixes (2026-12-30).

Token protection for HTML job routes, upload race/poll guards, cloud
unconfigured state, mobile nav, compare/history validation + error
pages, staged claim/concurrency/count caps, malformed-job/registry
defence, permission risk/dedupe, honest labels, cloud zip limits.
"""
import io
import json
import threading
import time
import zipfile

import pytest

import amasa.cloud_scan as cloud_scan
import amasa.web as web
from amasa.cloud_scan import CloudScanError, import_result_zip
from amasa.demo import DEMO_JOB_ID, build_demo_job
from amasa.storage import JobStore
from amasa.web import _permission_rows, create_app, dashboard_context
from tests.test_real_apk_upload import make_realistic_apk

TOKEN = "audit-secret-token"


@pytest.fixture()
def app_client(tmp_path, monkeypatch):
    monkeypatch.delenv("AMASA_API_TOKEN", raising=False)
    monkeypatch.delenv("AMASA_GITHUB_TOKEN", raising=False)
    app = create_app(store_root=tmp_path / "jobs")
    app.config.update(TESTING=True)
    return app, app.test_client()


def _stage(client, name="realapp.apk"):
    resp = client.post(
        "/api/uploads/stage",
        data={"apk": (io.BytesIO(make_realistic_apk()), name)},
        content_type="multipart/form-data")
    assert resp.status_code == 201, resp.data
    return resp.get_json()["upload_id"]


# --- (1) token protects HTML job routes, constant-time, UI handling ---

def test_token_protects_html_job_routes(app_client, monkeypatch):
    _app, client = app_client
    monkeypatch.setenv("AMASA_API_TOKEN", TOKEN)
    # Home without token: landing page only, no job data leaked.
    home = client.get("/")
    assert home.status_code == 200
    assert DEMO_JOB_ID not in home.get_data(as_text=True)
    for path in (f"/?job={DEMO_JOB_ID}", f"/jobs/{DEMO_JOB_ID}",
                 f"/jobs/{DEMO_JOB_ID}/engines",
                 f"/jobs/{DEMO_JOB_ID}/correlation"):
        assert client.get(path).status_code == 401, path
        assert client.get(
            path, headers={"X-AMASA-Token": TOKEN}).status_code == 200, path
        sep = "&" if "?" in path else "?"
        assert client.get(f"{path}{sep}token={TOKEN}").status_code == 200, path
        assert client.get(
            path, headers={"X-AMASA-Token": "wrong"}).status_code == 401, path
    # Evaluation redirects to the job page, token propagated.
    resp = client.get(f"/jobs/{DEMO_JOB_ID}/evaluation?token={TOKEN}")
    assert resp.status_code == 302
    assert f"token={TOKEN}" in resp.headers["Location"]
    assert client.get(
        f"/jobs/{DEMO_JOB_ID}/evaluation").status_code == 401
    # Public catalog stays public; no token configured -> open (local use).
    assert client.get("/catalog").status_code == 200
    monkeypatch.delenv("AMASA_API_TOKEN")
    assert client.get(f"/jobs/{DEMO_JOB_ID}").status_code == 200


def test_correlation_api_auth_before_load(app_client, monkeypatch):
    _app, client = app_client
    monkeypatch.setenv("AMASA_API_TOKEN", TOKEN)
    # Nonexistent job without token: 401, not a 404 existence oracle.
    assert client.get(
        "/api/jobs/no-such-job/correlation").status_code == 401
    assert client.get(
        "/api/jobs/no-such-job/correlation",
        headers={"X-AMASA-Token": TOKEN}).status_code == 404


def test_token_compare_is_constant_time_and_ui_propagates(app_client):
    import inspect
    assert "compare_digest" in inspect.getsource(web.create_app)
    _app, client = app_client
    html = client.get("/").get_data(as_text=True)
    assert "sessionStorage.setItem('amasa-token'" in html
    assert "X-AMASA-Token" in html          # fetch/XHR header
    assert "amasaWithToken" in html         # link propagation
    assert "replaceState" in html           # token stripped from URL


# --- (2) upload race / paste / poll / dead retry (JS contract) ---

def test_upload_race_paste_poll_and_dead_retry_guards(app_client):
    _app, client = app_client
    html = client.get("/").get_data(as_text=True)
    assert "wrapper._xhr.abort()" in html            # abort previous
    assert "_uploadSeq" in html                      # sequence guard
    assert "seq!==wrapper._uploadSeq" in html
    assert "e.stopPropagation();choose(files[0])" in html  # paste once
    assert "if(e.defaultPrevented)return" in html
    # poll stops on 404/401/non-JSON instead of looping forever
    assert "r.status===404" in html and "JSON.parse(text)" in html
    assert "networkRetries>5" in html
    # dead retry buttons: consumed upload -> hide + re-upload message
    assert "restoreButtons(wrapper,true)" in html
    assert "re-upload" in html
    assert "scanBtn.hidden=true;scanBtn.disabled=true" in html


# --- (3) cloud button unconfigured stays disabled ---

def test_cloud_unconfigured_button_stays_disabled(app_client, monkeypatch):
    _app, client = app_client
    home = client.get("/").get_data(as_text=True)
    assert 'data-cloud-unconfigured="1"' in home
    assert "setup baqi hai" in home
    cloud = client.get("/cloud").get_data(as_text=True)
    assert 'data-cloud-configured="0"' in cloud
    # JS reset/restore paths respect the unconfigured flag.
    assert "cloudUnconfigured(wrapper)" in home
    monkeypatch.setenv("AMASA_GITHUB_TOKEN", "gh-test")
    home2 = client.get("/").get_data(as_text=True)
    assert 'data-cloud-unconfigured="1"' not in home2
    assert 'data-cloud-configured="1"' in client.get(
        "/cloud").get_data(as_text=True)


# --- (4) mobile nav / grid / banner / topbar ---

def test_mobile_nav_and_layout_guards(app_client):
    _app, client = app_client
    for path in ("/", "/history", "/compare", "/cloud", "/catalog"):
        html = client.get(path).get_data(as_text=True)
        assert "data-mobile-nav" in html, path
        assert "max-width:min(360px,calc(100vw - 32px))" in html, path
        assert ".top{flex-wrap:wrap" in html, path
    home = client.get(f"/jobs/{DEMO_JOB_ID}").get_data(as_text=True)
    assert "perm-grid" in home
    assert ".perm-grid{grid-template-columns:minmax(0,1fr)!important}" in home


# --- (5) compare/history empty + validation, error pages ---

def test_compare_history_empty_states_and_validation(tmp_path, monkeypatch):
    monkeypatch.delenv("AMASA_API_TOKEN", raising=False)
    app = create_app(store_root=tmp_path / "jobs", seed_demo=False)
    client = app.test_client()
    compare = client.get("/compare").get_data(as_text=True)
    assert "data-compare-empty" in compare
    assert 'id="compare-existing-btn" disabled' in compare
    assert "oldSel.value===newSel.value" in compare  # same-job guard
    history = client.get("/history").get_data(as_text=True)
    assert "data-history-empty" in history
    assert 'id="history-compare-btn" disabled' in history
    assert "checked.length!==2" in history           # count guard


def test_in_app_error_pages_with_nav(app_client, monkeypatch):
    _app, client = app_client
    for path, code in (("/no-such-page", 404),
                       ("/jobs/no-such-job", 404)):
        resp = client.get(path)
        assert resp.status_code == code
        html = resp.get_data(as_text=True)
        assert "data-error-nav" in html
        assert 'href="/history"' in html and 'href="/cloud"' in html
    monkeypatch.setenv("AMASA_API_TOKEN", TOKEN)
    resp = client.get(f"/jobs/{DEMO_JOB_ID}")
    assert resp.status_code == 401
    assert "data-error-nav" in resp.get_data(as_text=True)
    # API errors stay JSON.
    resp = client.get("/api/jobs/nope", headers={"X-AMASA-Token": TOKEN})
    assert resp.status_code == 404 and resp.get_json()["error"]
    # 400 page (compare same job) is in-app too.
    monkeypatch.delenv("AMASA_API_TOKEN")
    resp = client.post("/compare", data={
        "old_job": DEMO_JOB_ID, "new_job": DEMO_JOB_ID})
    assert resp.status_code == 400
    assert "data-error-nav" in resp.get_data(as_text=True)


# --- (6) staged claim lock, concurrency cap, staged count cap ---

def test_staged_double_consume_claimed_once(app_client, monkeypatch):
    _app, client = app_client
    upload_id = _stage(client)
    started = threading.Event()
    release = threading.Event()
    real_analyze = web.analyze_apk_file

    def slow(*args, **kwargs):
        started.set()
        release.wait(timeout=10)
        return real_analyze(*args, **kwargs)

    monkeypatch.setattr(web, "analyze_apk_file", slow)
    resp = client.post(f"/api/uploads/{upload_id}/scan?background=1")
    assert resp.status_code == 202
    assert started.wait(timeout=5)
    # Second consume of the same staged upload is refused, not raced.
    again = client.post(f"/api/uploads/{upload_id}/scan?background=1")
    assert again.status_code == 409
    cloud = client.post("/api/cloud/start-staged",
                        json={"upload_id": upload_id})
    assert cloud.status_code == 409
    release.set()
    scan_id = resp.get_json()["scan_id"]
    deadline = time.time() + 30
    while time.time() < deadline:
        if client.get(f"/api/scans/{scan_id}").get_json()["status"] in (
                "completed", "failed"):
            break
        time.sleep(0.1)


def test_background_scan_concurrency_cap_queues(tmp_path, monkeypatch):
    monkeypatch.delenv("AMASA_API_TOKEN", raising=False)
    monkeypatch.setenv("AMASA_MAX_CONCURRENT_SCANS", "1")
    app = create_app(store_root=tmp_path / "jobs")
    client = app.test_client()
    assert app.config["AMASA_MAX_CONCURRENT_SCANS"] == 1
    release = threading.Event()
    real_analyze = web.analyze_apk_file

    def slow(*args, **kwargs):
        release.wait(timeout=10)
        return real_analyze(*args, **kwargs)

    monkeypatch.setattr(web, "analyze_apk_file", slow)
    ids = [_stage(client, f"app{i}.apk") for i in range(2)]
    scans = [client.post(f"/api/uploads/{u}/scan?background=1")
             .get_json()["scan_id"] for u in ids]
    time.sleep(0.5)
    statuses = [client.get(f"/api/scans/{s}").get_json()["status"]
                for s in scans]
    assert statuses.count("running") == 1
    assert statuses.count("queued") == 1
    release.set()
    for scan_id in scans:
        deadline = time.time() + 30
        while time.time() < deadline:
            if client.get(
                    f"/api/scans/{scan_id}").get_json()["status"] in (
                    "completed", "failed"):
                break
            time.sleep(0.1)


def test_staged_upload_count_cap(tmp_path, monkeypatch):
    monkeypatch.delenv("AMASA_API_TOKEN", raising=False)
    monkeypatch.setenv("AMASA_MAX_STAGED_UPLOADS", "2")
    app = create_app(store_root=tmp_path / "jobs")
    client = app.test_client()
    _stage(client, "a.apk")
    _stage(client, "b.apk")
    resp = client.post(
        "/api/uploads/stage",
        data={"apk": (io.BytesIO(make_realistic_apk()), "c.apk")},
        content_type="multipart/form-data")
    assert resp.status_code == 429
    assert "staged" in resp.get_json()["error"].lower()


# --- (7) malformed job / registries never 500 ---

def test_malformed_dashboard_context_no_500():
    job = build_demo_job()
    job.synthetic = False
    job.raw_outputs = {
        "components": {"Activities": "many", "Services": None,
                       "Receivers": -3, "Providers": [1], "Extra": "x"},
        "permissions": "android.permission.CAMERA",
        "extraction": {"mode": 5, "heap_mb": "lots",
                       "engine_status": ["jadx"],
                       "total_ram_mb": "unknown"},
        "risk_engine": {"findings": [{"rule_id": "X"}, "junk", 42],
                        "ssvc_actions": "nope",
                        "adjusted_health": "high"},
        "jadx": "not-a-dict",
    }
    job.artifact_coverage = {"jadx": "junk", "apktool": None}
    ctx = dashboard_context(job)
    assert ctx["components"] is None  # all-malformed -> honest empty
    assert [p["name"] for p in ctx["permissions"]] == ["CAMERA"]
    assert ctx["extraction"]["mode"] == "5"
    assert ctx["risk"]["ssvc_actions"] == {"Act": 0, "Attend": 0,
                                           "Track": 0}
    assert 0 <= ctx["health"] <= 100

    job.raw_outputs = {"components": [1, 2], "permissions": {"a": 1},
                       "extraction": "parallel", "risk_engine": [1]}
    ctx = dashboard_context(job)
    assert ctx["components"] is None
    assert ctx["permissions"] == []
    assert ctx["extraction"]["mode"]


def test_malformed_registries_pruned_no_500(tmp_path, monkeypatch):
    monkeypatch.delenv("AMASA_API_TOKEN", raising=False)
    root = tmp_path / "jobs"
    root.mkdir(parents=True)
    (root / "_scan_jobs.json").write_text(json.dumps({
        "bad1": "junk", "bad2": {"status": "weird"},
        "ok": {"scan_id": "ok", "status": "completed",
               "started_at": "soon", "finished_at": None,
               "label": "x.apk"}}))
    (root / "_cloud_pending.json").write_text(json.dumps({
        "1": "junk", "2": {"release_id": "abc", "tag": 5,
                           "created_at": "never"},
        "3": {"release_id": 9, "tag": "t", "created_at": 0}}))
    deleted = []
    monkeypatch.setattr(web, "delete_temp_apk",
                        lambda r, t: deleted.append((r, t)))
    monkeypatch.setenv("AMASA_GITHUB_TOKEN", "gh-test")
    app = create_app(store_root=root)
    client = app.test_client()
    active = client.get("/api/scans/active")
    assert active.status_code == 200
    assert [s["scan_id"] for s in active.get_json()["scans"]] == ["ok"]
    assert client.get("/cloud").status_code == 200  # stale cleanup
    assert (9, "t") in deleted


# --- (8) permission risk + full-name dedupe ---

def test_permission_risk_and_full_name_dedupe():
    rows = _permission_rows([
        "android.permission.ACCESS_BACKGROUND_LOCATION",
        "android.permission.MANAGE_EXTERNAL_STORAGE",
        "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
        "com.a.permission.READ",
        "com.b.permission.READ",
        "com.a.permission.READ",  # exact duplicate collapses
        42, None, "",
    ])
    by_full = {r["full_name"]: r for r in rows}
    for name in ("ACCESS_BACKGROUND_LOCATION", "MANAGE_EXTERNAL_STORAGE",
                 "BIND_NOTIFICATION_LISTENER_SERVICE"):
        assert by_full[f"android.permission.{name}"]["risk"] in (
            "HIGH", "CRITICAL"), name
    # Same short name, different packages: both kept.
    assert "com.a.permission.READ" in by_full
    assert "com.b.permission.READ" in by_full
    assert len(rows) == 5


# --- (9) honest labels, CWE search, top-12 note, Low/Info filters ---

def test_dashboard_honest_labels_cwe_and_filters(app_client):
    _app, client = app_client
    html = client.get(f"/jobs/{DEMO_JOB_ID}").get_data(as_text=True)
    assert "Live Analyzer: Active" not in html
    assert "SYSTEM: ACTIVE" not in html
    assert 'data-sev="LOW"' in html and 'data-sev="INFO"' in html
    assert "only search these top" in html
    assert "data-cwe=" in html
    ctx = dashboard_context(build_demo_job())
    assert ctx["pipeline_status"] in ("complete", "partial",
                                      "not_evaluated")
    if ctx["findings"]:
        assert "cwe" in ctx["findings"][0]


# --- (10) cloud import zip limits + PDF whitelist ---

def _zip(entries):
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return blob.getvalue()


def test_cloud_import_pdf_whitelist(tmp_path):
    job = build_demo_job()
    blob = _zip([
        ("job.json", json.dumps(job.to_dict())),
        ("reports/report_jadx.pdf", b"%PDF-1.4 ok"),
        ("reports/evil.pdf", b"%PDF-1.4 evil"),
        ("../../report_correlation.pdf", b"%PDF-1.4 corr"),
    ])
    store = JobStore(tmp_path / "jobs")
    import_result_zip(blob, store)
    reports = tmp_path / "jobs" / job.job_id / "reports"
    assert (reports / "report_jadx.pdf").exists()
    assert (reports / "report_correlation.pdf").exists()  # basename
    assert not (reports / "evil.pdf").exists()            # whitelist
    assert not (tmp_path / "evil.pdf").exists()


def test_cloud_import_zip_limits(tmp_path, monkeypatch):
    store = JobStore(tmp_path / "jobs")
    job = build_demo_job()
    many = [("job.json", json.dumps(job.to_dict()))] + [
        (f"f{i}.txt", b"x") for i in range(
            cloud_scan.MAX_RESULT_ENTRIES + 1)]
    with pytest.raises(CloudScanError, match="files"):
        import_result_zip(_zip(many), store)
    monkeypatch.setattr(cloud_scan, "MAX_RESULT_ENTRY_BYTES", 10)
    big = _zip([("job.json", json.dumps(job.to_dict())),
                ("reports/report_jadx.pdf", b"x" * 100)])
    with pytest.raises(CloudScanError):
        import_result_zip(big, store)
    monkeypatch.setattr(cloud_scan, "MAX_RESULT_ZIP_BYTES", 10)
    with pytest.raises(CloudScanError):
        import_result_zip(big, store)
    # Malformed job.json is a clean CloudScanError, not a 500.
    monkeypatch.setattr(cloud_scan, "MAX_RESULT_ZIP_BYTES",
                        100 * 1024 * 1024)
    monkeypatch.setattr(cloud_scan, "MAX_RESULT_ENTRY_BYTES",
                        50 * 1024 * 1024)
    with pytest.raises(CloudScanError):
        import_result_zip(_zip([("job.json", "{not json")]), store)
