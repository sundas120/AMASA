"""Windows automatic installer (install.ps1) contract.

The script itself only runs on Windows, so these tests pin its required
behaviour as text: one command installs Python deps, Java via winget,
official JADX/Apktool downloads into a user tools folder, user PATH
updates, and version verification with clear errors. The banner/docs
side is covered in test_system_requirements.py.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = (ROOT / "install.ps1").read_text(encoding="utf-8")


def test_installer_exists_and_is_powershell51_compatible():
    # No PowerShell 7-only operators, so Windows PowerShell 5.1 can run it.
    for forbidden in ("??", "?.", "&&", "||"):
        assert forbidden not in SCRIPT, forbidden
    assert SCRIPT.count("{") == SCRIPT.count("}")
    assert SCRIPT.count("(") == SCRIPT.count(")")


def test_installer_python_deps():
    assert "requirements.txt" in SCRIPT
    assert ".venv" in SCRIPT
    assert "'-m', 'pip', 'install'" in SCRIPT
    assert "Python.Python.3.12" in SCRIPT  # winget fallback for Python itself


def test_installer_java_via_winget():
    assert "EclipseAdoptium.Temurin.21.JDK" in SCRIPT
    assert "winget" in SCRIPT
    assert "Java 11+" in SCRIPT


def test_installer_official_downloads_only():
    assert "https://api.github.com/repos/skylot/jadx/releases/latest" in SCRIPT
    assert ("https://api.github.com/repos/iBotPeaches/Apktool/releases/latest"
            in SCRIPT)
    assert ("https://raw.githubusercontent.com/iBotPeaches/Apktool/master/"
            "scripts/windows/apktool.bat" in SCRIPT)
    # Refuses non-official download URLs and verifies published digests.
    assert "Refusing non-official" in SCRIPT
    assert "Get-FileHash" in SCRIPT and "SHA256" in SCRIPT
    assert "Expand-Archive" in SCRIPT
    assert "apktool.jar" in SCRIPT and "apktool.bat" in SCRIPT
    assert "jadx.bat" in SCRIPT


def test_installer_user_tools_folder_and_path():
    # Default is the repo-local AMASA\tools folder (detected before PATH);
    # -ToolsDir can still point at %LOCALAPPDATA%\AMASA\tools.
    assert "Join-Path $PSScriptRoot 'tools'" in SCRIPT
    assert "LOCALAPPDATA" in SCRIPT and "AMASA\\tools" in SCRIPT
    assert "Get-RepoLocalTool" in SCRIPT
    assert "jadx-*" in SCRIPT and "apktool_*.jar" in SCRIPT
    assert "SetEnvironmentVariable('Path'" in SCRIPT
    assert "'User'" in SCRIPT  # user PATH, no administrator rights
    assert "Add-ToUserPath" in SCRIPT


def test_installer_verifies_versions_and_fails_clearly():
    for needle in ("'-version'", "'--version'", "Verification failed",
                   "Manual fallback", "exit 1"):
        assert needle in SCRIPT, needle
    for tool in ("'java'", "'jadx'", "'apktool'"):
        assert tool in SCRIPT


def test_installer_idempotent_options():
    for needle in ("$Force", "$SkipPythonDeps", "$SkipJava", "$ToolsDir",
                   "already on PATH"):
        assert needle in SCRIPT, needle
