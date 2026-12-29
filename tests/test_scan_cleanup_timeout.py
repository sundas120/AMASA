"""Large-APK scan must never hang or lose its result (2026-12-29).

User scan ran 759s on a 156 MB GB WhatsApp APK, then died with
WinError 145 (directory not empty) deleting apktool_artifacts during
TemporaryDirectory cleanup and the whole result was lost as a 400.
"""
import os
import stat
import time

import pytest

from amasa import apk_scan, engines
from amasa.apk_scan import analyze_apk_file, cleanup_tree
from amasa.engines import run_external_engine, scan_artifact_tree
from amasa.models import ResultStatus
from tests.test_real_apk_upload import make_realistic_apk


def test_cleanup_failure_never_loses_scan(tmp_path, monkeypatch):
    apk = tmp_path / "realapp.apk"
    apk.write_bytes(make_realistic_apk())
    order = []

    def boom(*a, **k):
        order.append("cleanup")
        raise OSError(145, "The directory is not empty")

    monkeypatch.setattr(apk_scan.shutil, "rmtree", boom)
    monkeypatch.setattr(apk_scan.time, "sleep", lambda s: None)
    job = analyze_apk_file(
        apk, "realapp.apk", work_dir_parent=tmp_path / "scan_tmp",
        on_job_ready=lambda j: order.append("saved"))
    assert job.job_id.startswith("scan-")
    assert job.results
    # Saved before cleanup was even attempted.
    assert order[0] == "saved" and "cleanup" in order


def test_cleanup_tree_swallows_errors(tmp_path, monkeypatch):
    target = tmp_path / "tree"
    (target / "smali_classes12").mkdir(parents=True)
    (target / "smali_classes12" / "A.smali").write_text("x")
    monkeypatch.setattr(
        apk_scan.shutil, "rmtree",
        lambda *a, **k: (_ for _ in ()).throw(OSError(145, "not empty")))
    monkeypatch.setattr(apk_scan.time, "sleep", lambda s: None)
    assert cleanup_tree(target, retries=2) is False  # no raise


def test_rule_scan_deadline_partial_not_evaluated(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    for i in range(300):
        (root / f"F{i}.java").write_text(
            "class F { String x = \"hello world\"; }\n" * 3000)
    results, cov = scan_artifact_tree(
        "jadx", root, job_id="scan-000000000000", apk_sha256="0" * 64,
        deadline_seconds=0.05)
    assert cov["timed_out"] is True
    assert cov["scan_incomplete"] is True
    statuses = {r.status for r in results}
    # Presence rules ARE evaluated on scanned artifacts (NOT_FOUND
    # with a partial note); missing-control rules stay
    # NOT_EVALUATED because the control may be in unscanned files.
    assert ResultStatus.NOT_EVALUATED in statuses
    assert ResultStatus.NOT_FOUND in statuses
    absence = [r for r in results
               if r.rule_id in engines.ABSENCE_DETECTORS
               and r.status != ResultStatus.NOT_APPLICABLE]
    assert all(r.status in (ResultStatus.NOT_EVALUATED,
                            ResultStatus.FOUND) for r in absence)


@pytest.mark.skipif(os.name == "nt", reason="POSIX fake engine script")
def test_external_engine_timeout_kills_process_tree(tmp_path, monkeypatch):
    fake = tmp_path / "jadx"
    fake.write_text("#!/bin/sh\nsleep 60\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setattr(engines, "find_tool", lambda name: str(fake))
    started = time.monotonic()
    run = run_external_engine("jadx", tmp_path / "a.apk",
                              tmp_path / "out", timeout=1)
    elapsed = time.monotonic() - started
    assert elapsed < 15
    assert run["status"] == "engine_error"
    assert "Timed out after 1s" in run["detail"]
