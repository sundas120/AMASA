"""Audit fixes: engines.py + apk_scan.py (2026-12-30).

Absence rules on truncated/byte-capped/partial trees, Androguard
string chunking + cap flagging, nested-entry overwrite, >64 MB dex
skip coverage, per-dex JADX partial/zero-artifact honesty,
Androguard subprocess PYTHONPATH/cwd + honest label, env timeout
guards, Windows PATH, safe filename, PLATFORM-001 linearity,
fallback remaining timeout, sequential budget split, heap floors
vs available RAM (incl. available=0), permissions parse-fail None.
"""
import io
import os
import stat
import subprocess
import time
import zipfile
from pathlib import Path

import pytest

from amasa import apk_scan, engines
from amasa.apk_scan import (analyze_apk, analyze_apk_file,
                            extraction_plan, safe_apk_filename,
                            scan_timeouts)
from amasa.engines import run_external_engine, scan_artifact_tree
from amasa.models import ResultStatus

SHA = "b" * 64


def _status(results, rule):
    return next(r.status for r in results if r.rule_id == rule)


def _scan_tree(tmp_path, files, engine="jadx"):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return scan_artifact_tree(engine, tmp_path, job_id="audit-1",
                              apk_sha256=SHA,
                              app_package="com.example.app")


def _manifest_bytes(*strings):
    return b"\x03\x00\x08\x00" + b"".join(
        s.encode("utf-16-le") + b"\x00\x00" for s in strings)


def _apk_bytes(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _basic_apk(**extra):
    entries = {
        "AndroidManifest.xml": _manifest_bytes(
            "com.example.root", "android.permission.SEND_SMS"),
        "classes.dex": b"dex\n035\x00https://api.example.com\x00"
                       b"AES/ECB/PKCS5Padding\x00",
    }
    entries.update(extra)
    return _apk_bytes(entries)


def _fake_externals(monkeypatch, meta=None, meta_status=None,
                    external=None):
    """No real JADX/Apktool/Androguard subprocess in analyze tests."""
    if external is None:
        def external(engine, apk_path, out_dir, timeout, heap_mb=None,
                     threads=None):
            return {"engine": engine, "status": "unavailable",
                    "detail": "fake unavailable", "duration_seconds": 0.01}
    monkeypatch.setattr(apk_scan, "run_external_engine", external)
    status = meta_status or {"installed": False, "metadata_ok": False,
                             "error": "androguard package not installed"}
    monkeypatch.setattr(
        apk_scan, "_androguard_metadata_with_status",
        lambda *a, **k: (meta or {}, status))


# --- absence rules: truncated / byte-capped / partial ---------------------

def test_absence_not_evaluated_when_tree_truncated(tmp_path, monkeypatch):
    monkeypatch.setattr(engines, "_MAX_FILES", 1)
    results, cov = _scan_tree(tmp_path, {
        "com/example/app/A.java":
            'String u = "https://api.example.com"; String password;',
        "com/example/app/B.java": "CertificatePinner pinner;",
    })
    assert cov["truncated"] is True and cov["scan_incomplete"] is True
    # Control may be in the unscanned file: not FOUND, not NOT_FOUND.
    assert _status(results, "AMASA-NETWORK-003") == \
        ResultStatus.NOT_EVALUATED
    # Presence rules still evaluated on scanned files.
    assert _status(results, "AMASA-CRYPTO-001") == ResultStatus.NOT_FOUND


def test_absence_not_found_when_control_seen_despite_truncation(
        tmp_path, monkeypatch):
    monkeypatch.setattr(engines, "_MAX_FILES", 1)
    results, _cov = _scan_tree(tmp_path, {
        "com/example/app/A.java":
            'String u = "https://api.example.com"; CertificatePinner p;',
        "com/example/app/B.java": "class B {}",
    })
    assert _status(results, "AMASA-NETWORK-003") == ResultStatus.NOT_FOUND


def test_absence_not_evaluated_when_file_byte_capped(tmp_path, monkeypatch):
    monkeypatch.setattr(engines, "_MAX_BYTES", 200)
    text = ('String u = "https://api.example.com";\n'
            + "// padding\n" * 100
            + "CertificatePinner pinner;\n")
    results, cov = _scan_tree(tmp_path, {"com/example/app/A.java": text})
    assert cov["files_byte_capped"] == 1
    assert cov["byte_capped_files"]
    assert "BYTE-CAPPED" in cov["truncation_warning"]
    assert _status(results, "AMASA-NETWORK-003") == \
        ResultStatus.NOT_EVALUATED


def test_absence_not_evaluated_on_partial_external_engine(
        tmp_path, monkeypatch):
    def external(engine, apk_path, out_dir, timeout, heap_mb=None,
                 threads=None):
        if engine == "jadx":
            out = Path(out_dir) / "com/example/app"
            out.mkdir(parents=True, exist_ok=True)
            (out / "A.java").write_text(
                'String u = "https://api.example.com";')
            return {"engine": engine, "status": "completed_partial",
                    "detail": "JADX per-dex: failed dex: classes2.dex",
                    "duration_seconds": 0.01}
        return {"engine": engine, "status": "unavailable",
                "detail": "fake", "duration_seconds": 0.01}

    _fake_externals(monkeypatch, external=external)
    job = analyze_apk(_basic_apk(), "app.apk")
    assert _status(job.results_for("jadx"), "AMASA-NETWORK-003") == \
        ResultStatus.NOT_EVALUATED
    assert "classes2.dex" in \
        job.artifact_coverage["jadx"]["truncation_warning"]


# --- Androguard strings: chunked <1MB, cap flagged ------------------------

def test_strings_chunks_below_byte_cap(tmp_path):
    strings = [f"string-{i}-" + "x" * 40 for i in range(30_000)]
    paths = apk_scan._write_strings_chunks(tmp_path, "classes.dex", strings)
    assert len(paths) > 1
    assert all(p.stat().st_size < 1_000_000 for p in paths)
    assert all(p.name.endswith(".strings.txt") for p in paths)
    joined = "".join(p.read_text() for p in paths)
    assert strings[-1] in joined  # nothing past 1 MB silently lost


def test_extract_strings_cap_flag():
    data = b"aaaa\x00bbbb\x00cccc\x00"
    out, capped = apk_scan._extract_strings_with_cap(data, 2)
    assert len(out) == 2 and capped is True
    out, capped = apk_scan._extract_strings_with_cap(data, 10)
    assert capped is False and "cccc" in out


def test_strings_cap_flagged_in_coverage(monkeypatch):
    _fake_externals(monkeypatch)
    real_plan = extraction_plan

    def small_cap_plan():
        plan = real_plan(available_bytes=4 * 1024 ** 3,
                         total_bytes=4 * 1024 ** 3, cpu_count=4,
                         environ={})
        plan["androguard_caps"]["max_strings"] = 50
        return plan

    monkeypatch.setattr(apk_scan, "extraction_plan", small_cap_plan)
    dex = b"https://api.example.com\x00" + b"".join(
        f"unique_string_{i}\x00".encode() for i in range(500))
    job = analyze_apk(_apk_bytes({
        "AndroidManifest.xml": _manifest_bytes("com.example.root"),
        "classes.dex": dex}), "app.apk")
    cov = job.artifact_coverage["androguard"]
    assert "classes.dex" in cov["strings_capped_entries"]
    assert "STRINGS CAPPED" in cov["truncation_warning"]
    assert job.raw_outputs["strings_capped_entries"]
    assert _status(job.results_for("androguard"), "AMASA-NETWORK-003") == \
        ResultStatus.NOT_EVALUATED
    assert job.raw_outputs["extraction"]["engine_status"][
        "androguard"] == "completed_partial"


# --- nested entries must not overwrite root -------------------------------

def test_nested_manifest_dex_text_do_not_overwrite_root(monkeypatch):
    _fake_externals(monkeypatch)
    job = analyze_apk(_basic_apk(**{
        "assets/AndroidManifest.xml": _manifest_bytes(
            "com.evil.nested", "android.permission.READ_SMS"),
        "assets/classes.dex": b'"DES/CBC/PKCS5Padding"\x00',
        "assets/a/b.txt": "openFileOutput(x, MODE_WORLD_READABLE);",
        "assets/a__b.txt": "openFileOutput(x, MODE_WORLD_WRITEABLE);",
    }), "app.apk")
    assert job.package == "com.example.root"
    assert job.raw_outputs["permissions"] == ["android.permission.SEND_SMS"]
    assert job.raw_outputs["dex_files"] == 1
    assert job.raw_outputs["dex_files_total"] == 1
    andro = job.results_for("androguard")
    # Both colliding text names survived (unique output names)...
    assert _status(andro, "AMASA-STORAGE-004") == ResultStatus.FOUND
    assert _status(andro, "AMASA-STORAGE-005") == ResultStatus.FOUND
    # ...and nested dex strings were scanned without becoming root.
    assert _status(andro, "AMASA-CRYPTO-001") == ResultStatus.FOUND
    assert _status(andro, "AMASA-CRYPTO-002") == ResultStatus.FOUND


def test_nested_only_manifest_is_not_an_apk(monkeypatch):
    _fake_externals(monkeypatch)
    with pytest.raises(ValueError, match="not an Android APK"):
        analyze_apk(_apk_bytes({
            "assets/AndroidManifest.xml": _manifest_bytes("com.evil.x"),
            "assets/classes.dex": b"dex\x00"}), "app.apk")


# --- >64 MB dex skip warning/coverage -------------------------------------

def test_large_dex_skip_warned_and_absence_not_evaluated(
        tmp_path, monkeypatch):
    _fake_externals(monkeypatch)
    apk = tmp_path / "big.apk"
    with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml",
                    _manifest_bytes("com.example.root"))
        zf.writestr("classes.dex",
                    b"https://api.example.com\x00AES/ECB\x00")
        zf.writestr("classes2.dex", b"\x00" * (65 * 1024 * 1024))
    job = analyze_apk_file(apk, "big.apk")
    cov = job.artifact_coverage["androguard"]
    assert [e["name"] for e in cov["skipped_large_entries"]] == \
        ["classes2.dex"]
    assert "SKIPPED LARGE ENTRY" in cov["truncation_warning"]
    assert "classes2.dex" in cov["truncation_warning"]
    assert job.raw_outputs["dex_files"] == 1
    assert job.raw_outputs["dex_files_total"] == 2
    assert _status(job.results_for("androguard"), "AMASA-NETWORK-003") == \
        ResultStatus.NOT_EVALUATED


# --- per-dex JADX partial / zero artifacts --------------------------------

def _multi_dex_apk(path, dex_count=3, dex_mb=25):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", b"<manifest/>")
        for i in range(dex_count):
            name = "classes.dex" if i == 0 else f"classes{i + 1}.dex"
            zf.writestr(name, b"\x00" * (dex_mb * 1048576))
    return path


def _fake_jadx(tmp_path, body):
    fake = tmp_path / "jadx"
    fake.write_text("#!/bin/sh\n" + body)
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    return fake


@pytest.mark.skipif(os.name == "nt", reason="POSIX fake engine script")
def test_per_dex_any_failure_is_completed_partial_with_names(
        tmp_path, monkeypatch):
    apk = _multi_dex_apk(tmp_path / "big.apk")
    fake = _fake_jadx(tmp_path, (
        'out=""; prev=""; input=""\n'
        'for a in "$@"; do if [ "$prev" = "-d" ]; then out="$a"; fi; '
        'prev="$a"; input="$a"; done\n'
        'mkdir -p "$out/sources"\n'
        'echo "class A {}" > "$out/sources/A.java"\n'
        'case "$input" in *classes2.dex) echo boom >&2; exit 1;; esac\n'))
    monkeypatch.setattr(engines, "find_tool", lambda name: str(fake))
    run = run_external_engine("jadx", apk, tmp_path / "out",
                              timeout=60, heap_mb=1024, threads=2)
    assert run["status"] == "completed_partial"
    assert run["failed_dex"] == ["classes2.dex"]
    assert "classes2.dex" in run["detail"]
    assert run["dex_decompiled"] == 2 and run["dex_total"] == 3


@pytest.mark.skipif(os.name == "nt", reason="POSIX fake engine script")
def test_zero_artifacts_never_completed(tmp_path, monkeypatch):
    apk = tmp_path / "app.apk"
    apk.write_bytes(_basic_apk())
    fake = _fake_jadx(tmp_path, "exit 0\n")
    monkeypatch.setattr(engines, "find_tool", lambda name: str(fake))
    for engine in ("jadx", "apktool"):
        run = run_external_engine(engine, apk, tmp_path / f"out-{engine}",
                                  timeout=30, heap_mb=1024, threads=2)
        assert run["status"] == "engine_error", (engine, run)
        assert "no artifacts" in run["detail"]
        assert "NOT_EVALUATED" in run["detail"]


@pytest.mark.skipif(os.name == "nt", reason="POSIX fake engine script")
def test_per_dex_all_fail_no_artifacts_is_engine_error(
        tmp_path, monkeypatch):
    apk = _multi_dex_apk(tmp_path / "big.apk", dex_count=2)
    fake = _fake_jadx(tmp_path, "echo boom >&2\nexit 1\n")
    monkeypatch.setattr(engines, "find_tool", lambda name: str(fake))
    run = run_external_engine("jadx", apk, tmp_path / "out",
                              timeout=60, heap_mb=1024, threads=2)
    assert run["status"] == "engine_error"
    assert run["failed_dex"] == ["classes.dex", "classes2.dex"]
    assert "classes2.dex" in run["detail"]


# --- Androguard subprocess PYTHONPATH/cwd + honest label ------------------

def test_androguard_subprocess_pythonpath_and_cwd(monkeypatch):
    captured = {}

    def fake_run(cmd, **kwargs):
        captured.update(kwargs)
        return subprocess.CompletedProcess(
            cmd, 0, stdout='{"package": "com.x", "permissions": []}',
            stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.delenv("AMASA_ANDROGUARD_INPROCESS", raising=False)
    meta, status = apk_scan._androguard_metadata_with_status(
        Path("somewhere/app.apk"))
    repo_root = str(Path(apk_scan.__file__).resolve().parents[1])
    assert meta["package"] == "com.x" and status["metadata_ok"] is True
    assert captured["cwd"] == repo_root
    assert captured["env"]["PYTHONPATH"].split(os.pathsep)[0] == repo_root


def test_androguard_label_installed_but_metadata_failed(monkeypatch):
    _fake_externals(
        monkeypatch, meta={},
        meta_status={"installed": True, "metadata_ok": False,
                     "error": "parse failed"})
    job = analyze_apk(_basic_apk(), "app.apk")
    label = job.engine_versions["androguard"]
    assert "installed but metadata unavailable" in label
    assert "not installed" not in label


# --- scan_timeouts env guards ----------------------------------------------

@pytest.mark.parametrize("bad", ["abc", "-5", "0", "nan", "inf", ""])
def test_scan_timeouts_invalid_env_ignored(bad):
    timeouts = scan_timeouts(7, environ={"AMASA_ENGINE_TIMEOUT": bad,
                                         "AMASA_SCAN_TIMEOUT": bad})
    assert timeouts == {"engine_timeout_seconds": 240,
                        "scan_timeout_seconds": 600}


def test_scan_timeouts_valid_override_and_total_covers_engine():
    assert scan_timeouts(7, environ={"AMASA_ENGINE_TIMEOUT": "60"})[
        "engine_timeout_seconds"] == 60
    timeouts = scan_timeouts(7, environ={"AMASA_ENGINE_TIMEOUT": "900",
                                         "AMASA_SCAN_TIMEOUT": "100"})
    assert timeouts["scan_timeout_seconds"] > \
        timeouts["engine_timeout_seconds"]


# --- Windows PATH -----------------------------------------------------------

def test_engine_env_windows_path_has_no_posix_dirs():
    env = engines._build_engine_env(
        r"C:\tools\jadx\bin\jadx.bat", 1024,
        base_env={"PATH": r"C:\Windows\system32"}, os_name="nt")
    assert "/usr/local/bin" not in env["PATH"]
    assert ":/usr" not in env["PATH"]
    assert env["PATH"].split(";")[1] == r"C:\Windows\system32"
    assert env["JAVA_TOOL_OPTIONS"] == "-Xmx1024m"


def test_engine_env_posix_path_appends_fallback_dirs():
    env = engines._build_engine_env(
        "/opt/jadx/bin/jadx", 512, base_env={"PATH": "/custom"},
        os_name="posix")
    parts = env["PATH"].split(os.pathsep)
    assert parts[0] == "/opt/jadx/bin"
    assert "/usr/local/bin" in parts and "/usr/bin" in parts


# --- safe_apk_filename -------------------------------------------------------

def test_safe_apk_filename_preserves_apk_and_reserved_names():
    assert safe_apk_filename("a" * 100 + ".apk").endswith(".apk")
    assert len(safe_apk_filename("a" * 100 + ".apk")) == 80
    assert len(safe_apk_filename("b" * 100)) == 80
    assert safe_apk_filename("b" * 100).endswith(".apk")
    assert safe_apk_filename("CON.apk") == "_CON.apk"
    assert safe_apk_filename("con") == "_con.apk"
    assert safe_apk_filename("NUL.apk") == "_NUL.apk"
    assert safe_apk_filename("COM1.txt") == "_COM1.txt.apk"
    assert safe_apk_filename("lpt9.apk") == "_lpt9.apk"
    assert safe_apk_filename(".apk") == "uploaded.apk"
    assert safe_apk_filename('a<b>c:d"e.apk') == "a_b_c_d_e.apk"


# --- PLATFORM-001 linearity / launcher guard --------------------------------

def test_platform_001_matcher_linear_and_launcher_aware():
    launcher = ('<activity android:name=".Main" android:exported="true">'
                '<intent-filter><category '
                'android:name="android.intent.category.LAUNCHER"/>'
                '</intent-filter></activity>')
    assert engines._platform_001_match(launcher) is None
    assert engines._platform_001_match(
        launcher + '<activity android:name=".S" '
        'android:exported="true"></activity>') is not None
    # activity-alias is not an activity.
    assert engines._platform_001_match(
        '<activity-alias android:name=".A" '
        'android:exported="true"></activity-alias>') is None
    # Adversarial: many unterminated tags (old regex was quadratic).
    started = time.monotonic()
    assert engines._platform_001_match("<activity " * 20_000) is None
    assert engines._platform_001_match(launcher * 5_000) is None
    assert time.monotonic() - started < 5


# --- fallback retry uses remaining timeout ----------------------------------

def test_fallback_retry_gets_remaining_timeout(monkeypatch):
    calls = []

    def fake_run(cmd, env, timeout):
        calls.append(timeout)
        if len(calls) == 1:
            time.sleep(0.25)
            return {"returncode": 2, "timed_out": False, "stdout": "",
                    "stderr": "unknown option --log-level",
                    "duration": 0.25}
        return {"returncode": 0, "timed_out": False, "stdout": "",
                "stderr": "", "duration": 0.01}

    monkeypatch.setattr(engines, "_run_engine_cmd", fake_run)
    run = engines._run_with_arg_fallback(
        "jadx", ["--log-level", "error"], [], {}, 1.0,
        Path("/tmp"), {})
    assert run["returncode"] == 0
    assert calls[0] == 1.0
    assert 0 < calls[1] < 0.9  # remaining, not a fresh full timeout


def test_fallback_skipped_when_no_time_remaining(monkeypatch):
    calls = []

    def fake_run(cmd, env, timeout):
        calls.append(timeout)
        time.sleep(0.05)
        return {"returncode": 2, "timed_out": False, "stdout": "",
                "stderr": "unrecognized option", "duration": 0.05}

    monkeypatch.setattr(engines, "_run_engine_cmd", fake_run)
    run = engines._run_with_arg_fallback(
        "jadx", ["--x"], [], {}, 0.01, Path("/tmp"), {})
    assert len(calls) == 1
    assert run["fallback_skipped_no_time"] is True


# --- sequential timeout budget split -----------------------------------------

def test_sequential_engines_split_timeout_budget(monkeypatch):
    timeouts = {}

    def external(engine, apk_path, out_dir, timeout, heap_mb=None,
                 threads=None):
        timeouts[engine] = timeout
        return {"engine": engine, "status": "unavailable",
                "detail": "fake", "duration_seconds": 0.01}

    _fake_externals(monkeypatch, external=external)
    monkeypatch.setenv("AMASA_EXTRACTION", "sequential")
    monkeypatch.setenv("AMASA_ENGINE_TIMEOUT", "400")
    monkeypatch.setenv("AMASA_SCAN_TIMEOUT", "900")
    job = analyze_apk(_basic_apk(), "app.apk")
    # External budget ~= 900 - elapsed - 240 reserve ~= 660s: first
    # engine gets half, second gets the remaining (capped at 400).
    assert timeouts["jadx"] <= 335
    assert timeouts["apktool"] == 400
    assert timeouts["jadx"] + timeouts["apktool"] <= 740
    assert job.raw_outputs["extraction"]["engine_timeouts_seconds"] == \
        timeouts


# --- heap floors vs available / available=0 ----------------------------------

def test_extraction_plan_available_zero_is_known_critical():
    plan = extraction_plan(available_bytes=0, total_bytes=8 * 1024 ** 3,
                           cpu_count=4, environ={})
    assert plan["available_ram_mb"] == 0
    assert plan["available_ram_known"] is True
    assert plan["heap_floors_exceed_available"] is True
    assert plan["ram_warning"] and "0 MB available" in plan["ram_warning"]
    assert "exceeds the 0 MB available" in plan["ram_warning"]


def test_extraction_plan_floors_exceed_small_available_warns():
    plan = extraction_plan(available_bytes=512 * 1048576,
                           total_bytes=8 * 1024 ** 3, cpu_count=4,
                           environ={})
    assert plan["memory_budget_mb"]["jadx"] >= 1024  # floor kept
    assert plan["heap_floors_exceed_available"] is True
    assert "exceeds the 512 MB available" in plan["ram_warning"]
    roomy = extraction_plan(available_bytes=8 * 1024 ** 3,
                            total_bytes=8 * 1024 ** 3, cpu_count=4,
                            environ={})
    assert roomy["heap_floors_exceed_available"] is False
    assert roomy["ram_warning"] is None


# --- permissions parse-fail None vs parsed empty -----------------------------

def test_permissions_none_on_parse_failure(monkeypatch):
    _fake_externals(monkeypatch)
    job = analyze_apk(_apk_bytes({
        "AndroidManifest.xml": b"\x03\x00\x08\x00not-a-real-manifest",
        "classes.dex": b"dex\x00https://api.example.com\x00",
    }), "app.apk")
    assert job.raw_outputs["permissions"] is None
    assert job.raw_outputs["permissions_status"] == "parse_failed"


def test_permissions_empty_list_when_parsed_zero(monkeypatch):
    _fake_externals(
        monkeypatch,
        meta={"package": "com.example.zero", "permissions": [],
              "androguard_version": "4.x"},
        meta_status={"installed": True, "metadata_ok": True, "error": ""})
    job = analyze_apk(_basic_apk(), "app.apk")
    assert job.raw_outputs["permissions"] == []
    assert job.raw_outputs["permissions_status"] == "androguard"
    assert job.package == "com.example.zero"


def test_apktool_fallback_on_zero_artifacts(tmp_path, monkeypatch):
    """Old apt apktool rejecting flags with odd wording + zero
    artifacts must retry minimal args, not end 0/58."""
    from unittest import mock
    from amasa import engines
    apk = tmp_path / "x.apk"; apk.write_bytes(b"PK")
    calls = []
    def fake_run(cmd, env, timeout):
        calls.append(cmd)
        if len(calls) == 1:
            return {"returncode": 1, "timed_out": False, "stdout": "",
                    "stderr": "error: unexpected argument", "duration": 0.1}
        out = tmp_path / "out"; out.mkdir(exist_ok=True)
        (out / "AndroidManifest.xml").write_text("<manifest/>")
        return {"returncode": 0, "timed_out": False, "stdout": "",
                "stderr": "", "duration": 0.1}
    with mock.patch.object(engines, "find_tool", return_value="/usr/bin/apktool"), \
         mock.patch.object(engines, "_run_engine_cmd", side_effect=fake_run):
        out = engines.run_external_engine("apktool", apk, tmp_path / "out")
    assert len(calls) == 2
    assert "--only-main-classes" not in calls[1]
    assert out["status"] == "completed"
