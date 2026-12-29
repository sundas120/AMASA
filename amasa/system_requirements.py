"""System-tool requirements check (JADX / Apktool / Java).

JADX and Apktool are *system* tools, not Python packages: they cannot be
installed with ``pip install -r requirements.txt`` and both need a Java
runtime (64-bit Java 11 or later for current JADX; Apktool needs Java 8+).
Without them those two engines honestly report NOT_EVALUATED, which users
read as "the tool is broken" unless the missing prerequisite and the exact
install route for their OS are shown up front. This module is that check:
it is used at startup (console warning), on the home/dashboard pages
(banner), and in ``/healthz``.
"""
from __future__ import annotations

import platform
import shutil
from pathlib import Path
from typing import Callable, Optional

# (binary name, display label, what it is needed for)
REQUIRED_TOOLS = (
    ("jadx", "JADX", "decompiles DEX bytecode to Java source"),
    ("apktool", "Apktool", "decodes the manifest, resources and smali"),
    ("java", "Java 11+ (64-bit)", "runtime required by JADX and Apktool"),
)

JADX_RELEASES_URL = "https://github.com/skylot/jadx/releases/latest"
APKTOOL_INSTALL_URL = "https://apktool.org/docs/install/"
APKTOOL_BAT_URL = ("https://raw.githubusercontent.com/iBotPeaches/Apktool/"
                   "master/scripts/windows/apktool.bat")


def find_tool(name: str) -> Optional[str]:
    """Locate a system tool the same way the engine runner does.

    ``shutil.which`` honours PATH (and PATHEXT/.bat on Windows); the extra
    well-known locations mirror ``engines.run_external_engine`` so the
    banner never claims a tool is missing that a scan would have found.
    """
    found = shutil.which(name)
    if found:
        return found
    for candidate in (f"/usr/local/bin/{name}", f"/usr/bin/{name}",
                      f"/bin/{name}", f"/opt/{name}/bin/{name}",
                      f"/opt/homebrew/bin/{name}"):
        if Path(candidate).exists():
            return candidate
    return None


def _install_guidance(system: str, missing: list[str]) -> dict:
    """Exact install route for the detected OS, only for missing tools."""
    if not missing:
        return {"install_command": None, "install_steps": []}
    if system == "Linux":
        packages = {"jadx": "jadx", "apktool": "apktool",
                    "java": "default-jre-headless"}
        pkgs = " ".join(packages[name] for name in missing)
        return {
            "install_command": f"sudo apt update && sudo apt install -y {pkgs}",
            "install_steps": [
                "Kali / Debian / Ubuntu: run the command above in a terminal.",
                "Other Linux distributions: install the same tools with your "
                "package manager, or download JADX from "
                f"{JADX_RELEASES_URL} and Apktool from {APKTOOL_INSTALL_URL}, "
                "then put both on your PATH.",
                "Restart AMASA, then re-upload the APK so all three engines run.",
            ],
        }
    if system == "Darwin":
        packages = {"jadx": "jadx", "apktool": "apktool", "java": "openjdk"}
        pkgs = " ".join(packages[name] for name in missing)
        return {
            "install_command": f"brew install {pkgs}",
            "install_steps": [
                "macOS (Homebrew): run the command above in Terminal. "
                "No Homebrew yet? Install it from https://brew.sh first.",
                "Restart AMASA, then re-upload the APK so all three engines run.",
            ],
        }
    if system == "Windows":
        steps = []
        command = None
        if "java" in missing:
            command = ("winget install --id EclipseAdoptium.Temurin.21.JDK -e")
            steps.append(
                "Java 11+ (64-bit): run the winget command above in "
                "PowerShell, then open a NEW PowerShell window so PATH "
                "refreshes and check `java -version`.")
        if "jadx" in missing:
            steps.append(
                f"JADX: download the latest jadx-*.zip from {JADX_RELEASES_URL}, "
                "extract it (for example to C:\\Tools\\jadx), and add its "
                "`bin` folder (C:\\Tools\\jadx\\bin) to your user PATH "
                "(Settings > Environment Variables). Check with `jadx --version`.")
        if "apktool" in missing:
            steps.append(
                f"Apktool: follow {APKTOOL_INSTALL_URL} - download "
                f"apktool.bat ({APKTOOL_BAT_URL}) and the latest Apktool jar, "
                "rename the jar to apktool.jar, put both files in one folder "
                "(for example C:\\Tools\\apktool) and add that folder to your "
                "user PATH. Check with `apktool --version`.")
        steps.append(
            "Restart AMASA (close and re-run `python app.py`) after changing "
            "PATH, then re-upload the APK so all three engines run.")
        return {"install_command": command, "install_steps": steps}
    return {
        "install_command": None,
        "install_steps": [
            f"Install the missing tools ({', '.join(missing)}) plus a 64-bit "
            f"Java 11+ runtime: JADX from {JADX_RELEASES_URL}, Apktool from "
            f"{APKTOOL_INSTALL_URL}, and put them on your PATH.",
            "Restart AMASA, then re-upload the APK so all three engines run.",
        ],
    }


def check_system_tools(system: Optional[str] = None,
                       finder: Optional[Callable[[str], Optional[str]]] = None
                       ) -> dict:
    """Report which required system tools are present on this machine."""
    system = system or platform.system()
    finder = finder or find_tool
    tools = []
    for name, label, purpose in REQUIRED_TOOLS:
        path = finder(name)
        tools.append({"name": name, "label": label, "purpose": purpose,
                      "found": bool(path), "path": path})
    missing = [t["name"] for t in tools if not t["found"]]
    guidance = _install_guidance(system, missing)
    return {
        "os": system,
        "os_label": {"Darwin": "macOS"}.get(system, system or "unknown OS"),
        "tools": tools,
        "missing": missing,
        "all_present": not missing,
        **guidance,
        "verify_commands": ["java -version", "jadx --version",
                            "apktool --version"],
    }


def startup_warning(status: Optional[dict] = None) -> Optional[str]:
    """One console warning for `python app.py`, or None when all present."""
    status = status or check_system_tools()
    if status["all_present"]:
        return None
    labels = ", ".join(t["label"] for t in status["tools"] if not t["found"])
    lines = [
        f"WARNING: missing system tool(s): {labels}.",
        "JADX/Apktool are system tools, not pip packages - without them "
        "those engines will report NOT EVALUATED (Androguard still runs).",
    ]
    if status["install_command"]:
        lines.append(f"Install on {status['os_label']}: "
                     f"{status['install_command']}")
    lines.extend(f"  - {step}" for step in status["install_steps"])
    return "\n".join(lines)
