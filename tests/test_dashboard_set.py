"""Dashboard set properly: no stale demo labels, sticky sidebar everywhere,
counts consistent, MASVS meaning labelled, search/filter wired."""
from pathlib import Path

import pytest

import amasa.web as web
from amasa.demo import build_demo_job
from amasa.web import create_app, dashboard_context

TEMPLATES = Path(__file__).resolve().parent.parent / "amasa" / "templates"
JOB = "demo-synthetic-001"


@pytest.fixture()
def client(tmp_path):
    app = create_app(store_root=tmp_path / "jobs")
    app.config.update(TESTING=True)
    return app.test_client()


def test_no_stale_demo_labels_on_dashboard(client):
    html = client.get(f"/jobs/{JOB}").get_data(as_text=True)
    assert "AI Remediation" not in html
    assert "Future / Offline" not in html
    assert "Build v4.1.0" not in html
    assert "Vulnerability Trend" in html
    assert "max 200 MB" in html
    assert "Category clean rate" in html
    assert "not MASVS compliance" in html
    assert 'id="finding-search"' in html
    assert 'data-sev="CRITICAL"' in html


def test_counts_are_consistent():
    ctx = dashboard_context(build_demo_job())
    sev = ctx["severity_counts"]
    assert sum(sev.values()) == ctx["total_findings"]
    cc = ctx["stats"]["classification_counts"]
    assert (cc["AGREEMENT_3"] + cc["AGREEMENT_2"]
            + cc["SINGLE_ENGINE"]) == ctx["total_findings"]
    assert ctx["risk"]["findings_scored"] == ctx["total_findings"]
    for v in ctx["stats"]["per_engine"].values():
        assert v["found"] <= v["evaluated_completed"] <= v["applicable_rules"]


def test_sticky_sidebar_on_all_pages(client):
    for path in ("/", f"/jobs/{JOB}", "/history", "/catalog", "/compare",
                 f"/jobs/{JOB}/engines", f"/jobs/{JOB}/correlation"):
        html = client.get(path).get_data(as_text=True)
        assert "data-sticky-sidebar" in html, path
        assert "position:sticky" in html, path
        assert "100dvh - 53px" in html, path
    # compare result template carries the same shared sidebar
    assert "_sidebar.html" in (TEMPLATES / "compare_result.html").read_text()
    assert "position:sticky" in (TEMPLATES / "_sidebar.html").read_text()
    # responsive: sidebar hidden on narrow screens, layout collapses
    assert "@media(max-width:1100px)" in (TEMPLATES / "_sidebar.html").read_text()
    assert ".side{display:none}" in (TEMPLATES / "dashboard.html").read_text()


def test_system_tools_banner_absent_when_present(client, monkeypatch):
    monkeypatch.setattr(web, "check_system_tools",
                        lambda: {"all_present": True, "missing": [],
                                 "tools": [], "os_label": "Linux"})
    for path in ("/", f"/jobs/{JOB}"):
        html = client.get(path).get_data(as_text=True)
        assert "data-system-tools-banner" not in html, path
