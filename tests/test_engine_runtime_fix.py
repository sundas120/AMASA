"""Regression tests for the 2026-12-24 AndroGoat live-scan failures:
JADX OOM at -Xmx256m, and apktool missing from the live image."""
from pathlib import Path
from unittest import mock

from amasa import engines

ROOT = Path(__file__).resolve().parents[1]


def test_jadx_runs_with_limited_threads(tmp_path):
    apk = tmp_path / "x.apk"; apk.write_bytes(b"PK")
    fake = mock.Mock(returncode=0)
    def _comm(*a, **k):
        out = tmp_path / "out"; out.mkdir(parents=True, exist_ok=True)
        (out / "Main.java").write_text("class Main {}")
        return ("", "")
    fake.communicate.side_effect = _comm
    with mock.patch.object(engines, "find_tool", return_value="/usr/bin/jadx"), \
         mock.patch.object(engines.subprocess, "Popen", return_value=fake) as run:
        out = engines.run_external_engine("jadx", apk, tmp_path / "out")
    assert out["status"] == "completed"
    cmd = run.call_args[0][0]
    # Default 4 threads; extraction plan sizes it per machine.
    assert cmd[:3] == ["/usr/bin/jadx", "-j", "4"]


def test_dockerfile_heap_and_engine_binaries():
    docker = (ROOT / "Dockerfile").read_text()
    # Heap was tuned down to 384m for Railway RAM (issue 5,
    # 2026-12-28): larger heaps OOM-killed the container.
    assert '-Xmx384m' in docker
    assert '-Xmx256m' not in docker.split("ENV")[-1]
    assert "command -v apktool" in docker
    assert "command -v jadx" in docker
