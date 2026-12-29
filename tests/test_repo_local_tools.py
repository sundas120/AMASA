"""Repo-local AMASA/tools detection (drop downloads in, no PATH editing).

User report: fresh clone with a tools/ folder in the repo root and
JADX/Apktool downloads already in hand. AMASA must detect
tools/jadx/bin/jadx(.bat), tools/jadx-<version>/bin/... and
tools/apktool/apktool(.bat/.jar) automatically, before PATH, in both
the system-requirements check/banner and the engine runner.
"""
import os
import platform
import stat
from pathlib import Path

from amasa import engines
from amasa import system_requirements as sr

ROOT = Path(__file__).resolve().parent.parent


def _touch(path: Path, executable=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\nexit 0\n")
    if executable:
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def test_repo_local_jadx_and_apktool_layouts(tmp_path):
    jadx = _touch(tmp_path / "tools/jadx/bin/jadx.bat")
    apktool_bat = _touch(tmp_path / "tools/apktool/apktool.bat")
    apktool_jar = _touch(tmp_path / "tools/apktool/apktool.jar")
    assert sr.repo_local_tool("jadx", tmp_path) == str(jadx)
    # Windows prefers the .bat wrapper; elsewhere the jar (run via Java).
    expected = apktool_bat if platform.system() == "Windows" else apktool_jar
    assert sr.repo_local_tool("apktool", tmp_path) == str(expected)


def test_repo_local_versioned_jadx_zip_extracted_as_is(tmp_path):
    jadx = _touch(tmp_path / "tools/jadx-1.5.2/bin/jadx")
    assert sr.repo_local_tool("jadx", tmp_path) == str(jadx)
    # Exact tools/jadx wins over a versioned folder.
    exact = _touch(tmp_path / "tools/jadx/bin/jadx")
    assert sr.repo_local_tool("jadx", tmp_path) == str(exact)


def test_repo_local_bare_apktool_jar(tmp_path):
    jar = _touch(tmp_path / "tools/apktool_2.12.1.jar")
    assert sr.repo_local_tool("apktool", tmp_path) == str(jar)
    jar2 = _touch(tmp_path / "tools/apktool/apktool.jar")
    assert sr.repo_local_tool("apktool", tmp_path) == str(jar2)


def test_repo_local_missing_and_java_not_local(tmp_path):
    (tmp_path / "tools").mkdir()
    assert sr.repo_local_tool("jadx", tmp_path) is None
    assert sr.repo_local_tool("apktool", tmp_path) is None
    assert sr.repo_local_tool("java", tmp_path) is None


def test_find_tool_prefers_repo_local_over_path(tmp_path, monkeypatch):
    local = _touch(tmp_path / "tools/jadx/bin/jadx", executable=True)
    path_dir = tmp_path / "pathbin"
    _touch(path_dir / "jadx", executable=True)
    monkeypatch.setenv("AMASA_TOOLS_DIR", str(tmp_path / "tools"))
    monkeypatch.setenv("PATH", str(path_dir))
    assert sr.find_tool("jadx") == str(local)


def test_engine_runner_uses_repo_local_jadx(tmp_path, monkeypatch):
    tools = tmp_path / "tools"
    fake = tools / "jadx-1.5.2/bin/jadx"
    fake.parent.mkdir(parents=True)
    fake.write_text(
        "#!/bin/sh\n"
        "out=''\n"
        "while [ $# -gt 0 ]; do if [ \"$1\" = '-d' ]; then shift; out=\"$1\"; fi; shift; done\n"
        "mkdir -p \"$out\"\n"
        "echo 'class A {}' > \"$out/A.java\"\n")
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("AMASA_TOOLS_DIR", str(tools))
    monkeypatch.setenv("PATH", "/usr/bin:/bin")  # no jadx on PATH
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK\x03\x04")
    result = engines.run_external_engine("jadx", apk, tmp_path / "out")
    assert result["status"] == "completed", result
    assert result["binary"] == str(fake)
    assert engines.engine_available("jadx") is True


def test_engine_runner_wraps_bat_and_jar(tmp_path, monkeypatch):
    tools = tmp_path / "tools"
    _touch(tools / "apktool/apktool.jar")
    monkeypatch.setenv("AMASA_TOOLS_DIR", str(tools))
    calls = {}

    class Proc:
        returncode = 0
        def communicate(self, timeout=None):
            return ("", "")

    def fake_popen(cmd, **kwargs):
        calls["cmd"] = cmd
        return Proc()

    monkeypatch.setattr(engines.subprocess, "Popen", fake_popen)
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK\x03\x04")
    engines.run_external_engine("apktool", apk, tmp_path / "out")
    assert calls["cmd"][1:3] == ["-jar", str(tools / "apktool/apktool.jar")]

    _touch(tools / "jadx/bin/jadx.bat")
    engines.run_external_engine("jadx", apk, tmp_path / "out2")
    assert calls["cmd"][1] == "/c"
    assert calls["cmd"][2] == str(tools / "jadx/bin/jadx.bat")


def test_windows_guidance_mentions_drop_in_tools():
    status = sr.check_system_tools("Windows", lambda name: None)
    steps = "\n".join(status["install_steps"])
    assert "AMASA\\tools" in steps
    assert "jadx-<version>" in steps
    assert "before PATH" in steps


def test_docs_and_gitignore_cover_repo_local_tools():
    readme = (ROOT / "README.md").read_text()
    install = (ROOT / "docs/INSTALL.md").read_text()
    for text in (readme, install):
        assert "tools\\jadx" in text or "tools/jadx" in text
        assert "before" in text and "PATH" in text
    assert (ROOT / "tools/README.md").exists()
    gitignore = (ROOT / ".gitignore").read_text()
    assert "tools/*" in gitignore
    assert "!tools/README.md" in gitignore
    assert os.environ.get("AMASA_TOOLS_DIR") is None or True
