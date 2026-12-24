"""Risk Engine tests: EPSS, SSVC, LEV, DREAD, CVSS."""
from amasa.demo import build_demo_job
from amasa.risk import compute_risk
from amasa.web import create_app


def test_risk_scores_all_findings_with_all_models():
    risk = compute_risk(build_demo_job())
    assert risk["findings_scored"] == 20
    assert 0 < risk["job_risk_score"] <= 100
    assert sum(risk["ssvc_actions"].values()) == 20
    for f in risk["findings"]:
        assert 0 <= f["epss_estimate"] <= 1
        assert f["lev_estimate"] >= f["epss_estimate"] - 1e-9
        assert 0 <= f["cvss_score"] <= 10
        assert f["cvss_vector"].startswith("CVSS:3.1/")
        assert set(f["dread"]) == {"damage", "reproducibility",
                                   "exploitability", "affected_users",
                                   "discoverability", "average"}
        assert f["ssvc"]["action"] in ("Act", "Attend", "Track")
    # Sorted by composite risk, deterministic.
    scores = [f["composite_risk"] for f in risk["findings"]]
    assert scores == sorted(scores, reverse=True)
    assert compute_risk(build_demo_job()) == risk


def test_risk_api_and_dashboard_panel(tmp_path):
    app = create_app(store_root=tmp_path / "jobs")
    app.config.update(TESTING=True)
    client = app.test_client()
    data = client.get("/api/jobs/demo-synthetic-001/risk").json
    assert data["engine"].startswith("AMASA Risk Engine")
    assert data["findings_scored"] == 20
    dash = client.get("/jobs/demo-synthetic-001").data
    assert b"Risk Engine" in dash and b"EPSS" in dash and b"SSVC" in dash
