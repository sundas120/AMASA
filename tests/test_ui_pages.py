"""UI pages must be human-readable: no raw JSON dumps, no Research Gaps."""
import pytest

from amasa.web import create_app


@pytest.fixture()
def client(tmp_path):
    app = create_app(store_root=tmp_path / "jobs")
    app.config.update(TESTING=True)
    return app.test_client()


JOB = "demo-synthetic-001"


def test_no_research_gaps_in_ui(client):
    for path in ("/", f"/jobs/{JOB}", "/history", "/catalog",
                 f"/jobs/{JOB}/engines", f"/jobs/{JOB}/correlation"):
        assert b"Research Gaps" not in client.get(path).data, path


def test_engines_page_is_cards_not_raw_json(client):
    resp = client.get(f"/jobs/{JOB}/engines")
    assert resp.status_code == 200
    assert b"Engine Results" in resp.data
    assert b'"applicable_rules"' not in resp.data
    for label in (b"JADX", b"Apktool", b"Androguard"):
        assert label in resp.data


def test_correlation_and_catalog_light_pages(client):
    corr = client.get(f"/jobs/{JOB}/correlation")
    assert corr.status_code == 200
    assert b"Engine Correlation" in corr.data
    assert b"#060d16" not in corr.data  # old dark theme gone
    cat = client.get("/catalog")
    assert cat.status_code == 200
    assert b"Shared Rule Catalog" in cat.data
    assert b"#060d16" not in cat.data


def test_history_page_and_evaluation_redirect(client):
    hist = client.get("/history")
    assert hist.status_code == 200
    assert b"Scan History" in hist.data
    assert client.get(f"/jobs/{JOB}/evaluation").status_code == 302
    # Backend evaluation API is preserved.
    assert client.get(f"/api/jobs/{JOB}/evaluation").status_code == 200


def test_sidebar_links_are_pages_not_raw_json(client):
    dash = client.get(f"/jobs/{JOB}").data
    assert b'href="/history"' in dash
    assert b'href="/api/jobs"' not in dash
    assert b'href="/api/catalog"' not in dash
    assert b'href="/healthz"' not in dash
