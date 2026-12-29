"""Large multi-dex APK engines (GB WhatsApp 2026-12-29).

Screenshot: JADX 0/102 could not run, Apktool 11/58 timeout,
44.8% evaluated, available RAM 2257 MB, budgets 896/448/448.
Whole-APK JADX OOM'd to zero files; per-dex JADX + heap floors +
faster flags + partial-artifact evaluation fix it.
"""
import os
import stat
import zipfile

import pytest

from amasa import engines
from amasa.apk_scan import extraction_plan, scan_timeouts
from amasa.engines import apktool_args, jadx_args, run_external_engine
from pathlib import Path


def test_heap_floors_at_user_available_ram():
    plan = extraction_plan(available_bytes=2257 * 1048576,
                           total_bytes=8042 * 1048576,
                           cpu_count=4, environ={})
    budget = plan["memory_budget_mb"]
    assert budget["jadx"] >= 1024
    assert budget["apktool"] >= 512
    assert sum(budget.values()) <= 2257
    assert plan["mode"] == "parallel"


def test_timeouts_scale_with_apk_size():
    small = scan_timeouts(7, environ={})
    large = scan_timeouts(164, environ={})
    assert small["engine_timeout_seconds"] == 240
    assert large["engine_timeout_seconds"] > 360
    assert large["scan_timeout_seconds"] > small["scan_timeout_seconds"]
    override = scan_timeouts(164, environ={"AMASA_ENGINE_TIMEOUT": "60"})
    assert override["engine_timeout_seconds"] == 60


def test_faster_engine_flags():
    args = apktool_args(Path("/tmp/o"), Path("/tmp/a.apk"), 512)
    assert args[args.index("-j") + 1] == "1"
    assert "-b" in args and "--only-main-classes" in args
    jargs = jadx_args(Path("/tmp/o"), Path("/tmp/a.apk"), 2, simple=True)
    assert "simple" in jargs and "--no-res" in jargs


def _multi_dex_apk(path: Path, dex_count=3, dex_mb=25):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", b"<manifest/>")
        for i in range(dex_count):
            name = "classes.dex" if i == 0 else f"classes{i + 1}.dex"
            zf.writestr(name, b"\x00" * (dex_mb * 1048576))
    return path


@pytest.mark.skipif(os.name == "nt", reason="POSIX fake engine script")
def test_jadx_per_dex_on_large_apk(tmp_path, monkeypatch):
    apk = _multi_dex_apk(tmp_path / "big.apk")  # 75 MB, 3 dex
    calls = tmp_path / "calls.log"
    fake = tmp_path / "jadx"
    fake.write_text(
        "#!/bin/sh\n"
        f"echo \"$@\" >> {calls}\n"
        "out=\"\"\n"
        "prev=\"\"\n"
        "for a in \"$@\"; do if [ \"$prev\" = \"-d\" ]; then out=\"$a\"; fi; prev=\"$a\"; done\n"
        "mkdir -p \"$out/sources/com/example\"\n"
        "echo 'class A { Cipher.getInstance(\"AES/ECB\"); }' > \"$out/sources/com/example/A.java\"\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setattr(engines, "find_tool", lambda name: str(fake))
    run = run_external_engine("jadx", apk, tmp_path / "out",
                              timeout=60, heap_mb=1024, threads=2)
    assert run["status"] == "completed"
    assert "all 3 dex" in run["detail"]
    lines = calls.read_text().strip().splitlines()
    assert len(lines) == 3  # one run per dex, not whole-APK
    assert all("simple" in line for line in lines)
    assert len(list((tmp_path / "out").rglob("*.java"))) == 3


@pytest.mark.skipif(os.name == "nt", reason="POSIX fake engine script")
def test_jadx_oom_partial_still_has_artifacts(tmp_path, monkeypatch):
    apk = _multi_dex_apk(tmp_path / "big.apk", dex_count=2, dex_mb=25)
    fake = tmp_path / "jadx"
    fake.write_text(
        "#!/bin/sh\n"
        "out=\"\"; prev=\"\"\n"
        "for a in \"$@\"; do if [ \"$prev\" = \"-d\" ]; then out=\"$a\"; fi; prev=\"$a\"; done\n"
        "mkdir -p \"$out/sources\"\n"
        "echo 'class A {}' > \"$out/sources/A.java\"\n"
        "echo 'java.lang.OutOfMemoryError: Java heap space' >&2\n"
        "exit 1\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setattr(engines, "find_tool", lambda name: str(fake))
    run = run_external_engine("jadx", apk, tmp_path / "out",
                              timeout=60, heap_mb=1024, threads=2)
    assert run["status"] == "completed_partial"
    assert list((tmp_path / "out").rglob("*.java"))
