"""Parallel-by-default extraction (owner request 2026-12-29).

Local PC: JADX+Apktool concurrent. Railway: sequential automatically.
AMASA_EXTRACTION=sequential|parallel overrides either way. Heap caps
scale with available RAM so parallel does not OOM small machines.
"""
import threading
import time

import amasa.apk_scan as apk_scan
from amasa.apk_scan import analyze_apk, extraction_plan
from amasa.web import create_app
from tests.test_real_apk_upload import make_realistic_apk

GB = 1024 ** 3


def test_local_default_is_parallel_even_on_small_ram():
    plan = extraction_plan(available_bytes=1 * GB, total_bytes=2 * GB,
                           cpu_count=4, environ={})
    assert plan["mode"] == "parallel"
    assert plan["heap_mb"] == {"jadx": 512, "apktool": 256}


def test_heap_scales_with_machine_ram():
    # 40% of total RAM for both JVMs, split 2:1, capped at 8 GB total.
    cases = {4: {"jadx": 1088, "apktool": 512},
             8: {"jadx": 2176, "apktool": 1088},
             16: {"jadx": 4352, "apktool": 2176},
             32: {"jadx": 5440, "apktool": 2688}}
    for total_gb, expected in cases.items():
        plan = extraction_plan(available_bytes=total_gb * GB // 2,
                               total_bytes=total_gb * GB,
                               cpu_count=4, environ={})
        assert plan["mode"] == "parallel", total_gb
        assert plan["heap_mb"] == expected, total_gb
        assert plan["total_ram_mb"] == total_gb * 1024


def test_heap_env_overrides_win():
    plan = extraction_plan(
        available_bytes=4 * GB, total_bytes=8 * GB, cpu_count=4,
        environ={"AMASA_JADX_HEAP_MB": "1024",
                 "AMASA_APKTOOL_HEAP_MB": "512"})
    assert plan["heap_mb"] == {"jadx": 1024, "apktool": 512}


def test_railway_auto_is_sequential_but_override_wins():
    railway = {"RAILWAY_ENVIRONMENT": "production"}
    plan = extraction_plan(available_bytes=16 * GB, cpu_count=8,
                           environ=railway)
    assert plan["mode"] == "sequential"
    forced = extraction_plan(available_bytes=16 * GB, cpu_count=8,
                             environ={**railway,
                                      "AMASA_EXTRACTION": "parallel"})
    assert forced["mode"] == "parallel"
    seq = extraction_plan(available_bytes=16 * GB, cpu_count=8,
                          environ={"AMASA_EXTRACTION": "sequential"})
    assert seq["mode"] == "sequential"
    assert seq["heap_mb"]["jadx"] == 4096  # one JVM, capped 4 GB


def _fake_engine_factory(record):
    def fake(engine, apk_path, out_dir, timeout, heap_mb=None, threads=None):
        record.append((engine, "start", time.monotonic(), heap_mb, threads))
        time.sleep(0.35)
        record.append((engine, "end", time.monotonic(), heap_mb, threads))
        return {"engine": engine, "status": "unavailable",
                "detail": "fake engine for timing test",
                "duration_seconds": 0.35}
    return fake


def test_parallel_engines_actually_overlap(monkeypatch):
    monkeypatch.delenv("RAILWAY_ENVIRONMENT", raising=False)
    monkeypatch.setenv("AMASA_EXTRACTION", "parallel")
    record = []
    monkeypatch.setattr(apk_scan, "run_external_engine",
                        _fake_engine_factory(record))
    started = time.monotonic()
    job = analyze_apk(make_realistic_apk(), "realapp.apk")
    wall = time.monotonic() - started
    starts = [t for _e, kind, t, _h, _th in record if kind == "start"]
    ends = [t for _e, kind, t, _h, _th in record if kind == "end"]
    assert max(starts) < min(ends)  # both running at the same time
    assert wall < 0.65  # two 0.35s engines overlapped, not 0.70s series
    assert job.raw_outputs["extraction"]["mode"] == "parallel"
    assert {h for _e, _k, _t, h, _th in record}  # heap caps passed


def test_sequential_engines_do_not_overlap(monkeypatch):
    monkeypatch.setenv("AMASA_EXTRACTION", "sequential")
    record = []
    monkeypatch.setattr(apk_scan, "run_external_engine",
                        _fake_engine_factory(record))
    job = analyze_apk(make_realistic_apk(), "realapp.apk")
    order = [(e, kind) for e, kind, _t, _h, _th in record]
    assert order == [("jadx", "start"), ("jadx", "end"),
                     ("apktool", "start"), ("apktool", "end")]
    assert job.raw_outputs["extraction"]["mode"] == "sequential"


def test_healthz_and_dashboard_show_mode(tmp_path, monkeypatch):
    monkeypatch.delenv("RAILWAY_ENVIRONMENT", raising=False)
    monkeypatch.setenv("AMASA_EXTRACTION", "parallel")
    app = create_app(store_root=tmp_path / "jobs")
    client = app.test_client()
    health = client.get("/healthz").get_json()
    assert health["extraction"] == "parallel"
    assert health["extraction_detail"]["heap_mb"]["jadx"] > 0
    page = client.get("/jobs/demo-synthetic-001")
    assert b"Extraction:" in page.data
    assert b"parallel" in page.data
