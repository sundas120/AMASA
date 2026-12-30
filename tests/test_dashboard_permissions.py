"""Dashboard permissions card + partial-engine explanation.

GB WhatsApp (2026-12-29): 100+ declared permissions rendered as one
pages-long list with duplicate short names (READ, READ_SETTINGS from
several packages), and "Apktool 11/58, 47 not eval." with no reason.
The card must dedupe, sort by severity, show top 10 + count summary,
collapse the rest behind Show all, and explain a partial/timeout
engine in plain words (NOT_EVALUATED = could not check, not safe).
"""
import pytest

from amasa.demo import build_demo_job
from amasa.models import ResultStatus
from amasa.web import _permission_rows, create_app, dashboard_context


def _big_permission_list():
    perms = [
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.CAMERA",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.INTERNET",
        # duplicates of the same short name from other packages
        "com.whatsapp.permission.READ",
        "com.example.permission.READ",
        "com.whatsapp.permission.READ_SETTINGS",
        "com.other.permission.READ_SETTINGS",
        "android.permission.READ_SETTINGS",
    ]
    perms += [f"android.permission.PERM_{i:03d}" for i in range(120)]
    perms += ["android.permission.CAMERA"]  # exact duplicate
    return perms


def test_permission_rows_dedupe_and_sort_by_severity():
    rows = _permission_rows(_big_permission_list())
    names = [r["name"] for r in rows]
    full=[r.get("full_name") or r["name"] for r in rows]
    assert len(full) == len(set(full)), "duplicate full names remain"
    assert names.count("READ") == 2  # distinct packages kept
    assert names.count("READ_SETTINGS") == 3
    assert names.count("CAMERA") == 1
    risks = [r["risk"] for r in rows]
    order = {"CRITICAL": 0, "HIGH": 1, "LOW": 2, "INFO": 3}
    assert risks == sorted(risks, key=order.get)
    assert rows[0]["risk"] == "CRITICAL"
    assert {r["name"] for r in rows[:2]} == {"SEND_SMS", "RECEIVE_SMS"}


def _job_with(permissions, apktool_status="timeout_partial"):
    job = build_demo_job()
    job.synthetic = False
    job.raw_outputs = {
        "permissions": permissions,
        "components": {"Activities": 892, "Services": 67,
                       "Receivers": 71, "Providers": 24},
        "extraction": {"mode": "parallel", "reason": "test",
                       "engine_timeout_seconds": 240,
                       "engine_status": {"jadx": "completed",
                                         "apktool": apktool_status,
                                         "androguard": "completed"}},
        "apktool": {"status": apktool_status,
                    "detail": "Timed out after 240s; partial artifacts "
                              "were scanned with NOT_EVALUATED."},
    }
    # Apktool: 11 of its 58 applicable rules evaluated, 47 NOT_EVALUATED
    # (the GB WhatsApp screenshot numbers).
    from amasa.catalog import get_catalog
    applicable = {r.rule_id for r in get_catalog()
                  if "apktool" in r.applicable_engines}
    assert len(applicable) == 58
    seen = 0
    for r in job.results:
        if r.engine != "apktool":
            continue
        if r.rule_id in applicable:
            seen += 1
            r.status = (ResultStatus.NOT_FOUND if seen <= 11
                        else ResultStatus.NOT_EVALUATED)
            r.evidence = []
        else:
            r.status = ResultStatus.NOT_APPLICABLE
            r.evidence = []
    return job


def test_dashboard_context_top10_summary_and_rest():
    ctx = dashboard_context(_job_with(_big_permission_list()))
    summary = ctx["permission_summary"]
    assert summary["total"] == len(ctx["permissions"])
    assert summary["showing"] == 10
    assert len(ctx["permissions_top"]) == 10
    assert len(ctx["permissions_rest"]) == summary["total"] - 10
    assert summary["duplicates_removed"] > 0
    assert summary["critical"] == 2
    assert summary["high"] >= 2
    top_risks = [p["risk"] for p in ctx["permissions_top"]]
    assert top_risks[0] == "CRITICAL"


def test_apktool_partial_timeout_notice_is_plain():
    ctx = dashboard_context(_job_with(_big_permission_list()))
    notices = {n["engine"]: n for n in ctx["engine_notices"]}
    assert "apktool" in notices
    n = notices["apktool"]
    assert n["evaluated_completed"] == 11
    assert n["applicable_rules"] == 58
    assert n["not_evaluated"] == 47
    assert "partial (timeout)" in n["headline"]
    assert "11/58" in n["headline"]
    assert "47 rule(s) are NOT_EVALUATED" in n["reason"]
    assert "could not be checked" in n["reason"]
    assert "does not mean safe" in n["reason"]


@pytest.fixture()
def client(tmp_path):
    app = create_app(store_root=tmp_path / "jobs")
    app.config.update(TESTING=True)
    return app.test_client()


def test_dashboard_html_collapses_long_permission_list(client):
    store = client.application.config["AMASA_STORE"]
    job = _job_with(_big_permission_list())
    job.job_id = "scan-0123456789ab"
    for r in job.results:
        r.job_id = job.job_id
    store.save(job)
    html = client.get(f"/jobs/{job.job_id}").get_data(as_text=True)
    assert "data-permission-summary" in html
    assert "unique permissions" in html
    assert "duplicate(s) removed" in html
    assert "showing top 10" in html
    # Rest is collapsed behind a Show all toggle, not rendered open.
    assert "<details data-permissions-all>" in html
    assert "<details data-permissions-all open" not in html
    assert "Show all" in html
    # Partial engine explained on the page, pipeline + correlation too.
    assert "data-engine-notices" in html
    assert "Apktool partial (timeout) — 11/58" in html
    assert "Partial 11/58" in html
    assert "NOT_EVALUATED (could not check, not safe)" in html
    assert ">Partial<" in html
