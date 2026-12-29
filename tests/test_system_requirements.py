"""JADX/Apktool/Java are system tools, not pip packages.

Regression coverage for the user report: on Windows (no jadx/apktool on
PATH) the dashboard only said NOT EVALUATED. AMASA must name the missing
system tool and show the exact install route for the detected OS on the
home/dashboard pages, at startup, and in /healthz - and show no banner
when all tools are present (the live deployment).
"""
from pathlib import Path

import pytest

from amasa import system_requirements as sr
from amasa.web import create_app

ROOT = Path(__file__).resolve().parent.parent


def _finder(present):
    return lambda name: f"/usr/bin/{name}" if name in present else None


def test_all_present_no_warning():
    status = sr.check_system_tools("Linux", _finder({"jadx", "apktool", "java"}))
    assert status["all_present"] is True
    assert status["missing"] == []
    assert status["install_command"] is None
    assert sr.startup_warning(status) is None


def test_linux_missing_exact_apt_command():
    status = sr.check_system_tools("Linux", _finder({"java"}))
    assert status["missing"] == ["jadx", "apktool"]
    assert status["install_command"] == (
        "sudo apt update && sudo apt install -y jadx apktool")
    warning = sr.startup_warning(status)
    assert "JADX" in warning and "Apktool" in warning
    assert "not pip packages" in warning
    assert "sudo apt install -y jadx apktool" in warning


def test_linux_missing_java_only():
    status = sr.check_system_tools("Linux", _finder({"jadx", "apktool"}))
    assert status["missing"] == ["java"]
    assert status["install_command"].endswith("default-jre-headless")


def test_windows_missing_one_automatic_command():
    status = sr.check_system_tools("Windows", _finder(set()))
    assert status["missing"] == ["jadx", "apktool", "java"]
    assert status["install_command"] == (
        "powershell -ExecutionPolicy Bypass -File .\\install.ps1")
    steps = "\n".join(status["install_steps"])
    assert "automatic" in steps.lower()
    assert "winget" in steps and "PATH" in steps
    assert "https://github.com/skylot/jadx/releases/latest" in steps
    assert "https://apktool.org/docs/install/" in steps
    warning = sr.startup_warning(status)
    assert "install.ps1" in warning


def test_macos_missing_brew_command():
    status = sr.check_system_tools("Darwin", _finder(set()))
    assert status["os_label"] == "macOS"
    assert status["install_command"] == "brew install jadx apktool openjdk"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    app = create_app(store_root=tmp_path / "jobs")
    app.config.update(TESTING=True)
    return app.test_client()


def test_home_and_dashboard_banner_when_tools_missing(client, monkeypatch):
    monkeypatch.setattr(sr, "find_tool", lambda name: None)
    # web.py imported check_system_tools directly; it resolves find_tool
    # inside system_requirements, so patching there is enough.
    home = client.get("/").get_data(as_text=True)
    assert "data-system-tools-banner" in home
    assert "Missing system tools" in home
    assert "NOT EVALUATED" in home
    assert "not Python packages" in home
    dash = client.get("/jobs/demo-synthetic-001").get_data(as_text=True)
    assert "data-system-tools-banner" in dash


def test_no_banner_when_tools_present(client, monkeypatch):
    monkeypatch.setattr(sr, "find_tool", lambda name: f"/usr/bin/{name}")
    home = client.get("/").get_data(as_text=True)
    assert "data-system-tools-banner" not in home
    dash = client.get("/jobs/demo-synthetic-001").get_data(as_text=True)
    assert "data-system-tools-banner" not in dash
    health = client.get("/healthz").get_json()
    assert health["system_tools"]["all_present"] is True
    assert health["system_tools"]["missing"] == []


def test_healthz_reports_missing(client, monkeypatch):
    monkeypatch.setattr(sr, "find_tool", lambda name: None)
    health = client.get("/healthz").get_json()
    assert health["system_tools"]["all_present"] is False
    assert health["system_tools"]["missing"] == ["jadx", "apktool", "java"]


def test_requirements_txt_says_system_tools_not_pip():
    text = (ROOT / "requirements.txt").read_text()
    assert "SYSTEM tools" in text
    assert "NOT installed by pip" in text
    assert "sudo apt install -y jadx apktool" in text
    assert "brew install jadx apktool" in text


def test_readme_and_install_doc_list_system_requirements():
    readme = (ROOT / "README.md").read_text()
    assert "## System requirements" in readme
    assert "sudo apt update && sudo apt install -y jadx apktool" in readme
    assert "brew install jadx apktool openjdk" in readme
    assert "powershell -ExecutionPolicy Bypass -File .\\install.ps1" in readme
    assert "docs/INSTALL.md" in readme
    install = (ROOT / "docs" / "INSTALL.md").read_text()
    assert "powershell -ExecutionPolicy Bypass -File .\\install.ps1" in install
    assert "winget install --id EclipseAdoptium.Temurin.21.JDK -e" in install
    for needle in ("jadx --version", "apktool --version", "java -version",
                   "https://github.com/skylot/jadx/releases/latest",
                   "https://apktool.org/docs/install/", "NOT EVALUATED"):
        assert needle in install
