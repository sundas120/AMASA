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

import os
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


REPO_ROOT = Path(__file__).resolve().parent.parent


def _tools_dir(repo_root: Optional[Path] = None) -> Path:
    override = os.environ.get("AMASA_TOOLS_DIR")
    if override:
        return Path(override).expanduser()
    return (repo_root or REPO_ROOT) / "tools"


def repo_local_tool(name: str,
                    repo_root: Optional[Path] = None) -> Optional[str]:
    """Find JADX/Apktool dropped into the repo-local ``tools/`` folder.

    Checked before PATH so a user can simply extract downloads into
    ``AMASA/tools`` without editing PATH. Supported layouts:
    ``tools/jadx/bin/jadx(.bat/.cmd/.exe)``,
    ``tools/jadx-<version>/bin/jadx...`` (official zip extracted as-is),
    ``tools/apktool/apktool(.bat/.cmd/.exe/.jar)``,
    ``tools/apktool-<version>/apktool...`` and a bare
    ``tools/apktool.jar`` / ``tools/apktool_<version>.jar``.
    ``AMASA_TOOLS_DIR`` overrides the tools folder location.
    """
    tools = _tools_dir(repo_root)
    if not tools.is_dir():
        return None
    windows = platform.system() == "Windows"
    if name == "jadx":
        roots = [tools / "jadx"] + sorted(
            (d for d in tools.glob("jadx-*") if d.is_dir()), reverse=True)
        names = (["jadx.bat", "jadx.cmd", "jadx.exe", "jadx"] if windows
                 else ["jadx", "jadx.bat", "jadx.cmd", "jadx.exe"])
        for root in roots:
            for filename in names:
                candidate = root / "bin" / filename
                if candidate.is_file():
                    return str(candidate)
        return None
    if name == "apktool":
        roots = [tools / "apktool"] + sorted(
            (d for d in tools.glob("apktool-*") if d.is_dir()), reverse=True)
        names = (["apktool.bat", "apktool.cmd", "apktool.exe", "apktool",
                  "apktool.jar"] if windows else
                 ["apktool", "apktool.jar", "apktool.bat", "apktool.cmd",
                  "apktool.exe"])
        for root in roots:
            for filename in names:
                candidate = root / filename
                if candidate.is_file():
                    return str(candidate)
            jars = sorted(root.glob("apktool_*.jar"), reverse=True) + \
                sorted(root.glob("apktool-*.jar"), reverse=True)
            if jars:
                return str(jars[0])
        for filename in names:
            candidate = tools / filename
            if candidate.is_file():
                return str(candidate)
        jars = sorted(tools.glob("apktool_*.jar"), reverse=True) + \
            sorted(tools.glob("apktool-*.jar"), reverse=True)
        if jars:
            return str(jars[0])
        return None
    return None


def find_tool(name: str) -> Optional[str]:
    """Locate a system tool the same way the engine runner does.

    Repo-local ``tools/`` wins first (drop downloads in ``AMASA/tools``,
    no PATH editing), then ``shutil.which`` honours PATH (and
    PATHEXT/.bat on Windows); the extra well-known locations mirror
    ``engines.run_external_engine`` so the banner never claims a tool is
    missing that a scan would have found.
    """
    local = repo_local_tool(name)
    if local:
        return local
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
        # One automatic command: install.ps1 installs Python deps, Java
        # (winget), and the official JADX/Apktool downloads, adds them to
        # the user PATH and verifies all three versions. No manual steps.
        return {
            "install_command": (
                "powershell -ExecutionPolicy Bypass -File .\\install.ps1"),
            "install_steps": [
                "Windows automatic setup: open PowerShell in the AMASA "
                "folder and run the command above. It installs Python "
                "dependencies (.venv + requirements.txt), Java 11+ via "
                "winget when missing, and the latest official JADX zip + "
                "Apktool jar/bat into the repo-local tools folder "
                "(AMASA\\tools, override with -ToolsDir), adds them to "
                "your user PATH, and verifies java/jadx/apktool "
                "versions. No administrator rights needed.",
                "Then open a NEW PowerShell window (PATH changes apply to "
                "new windows), restart AMASA (`python app.py`), and "
                "re-upload the APK so all three engines run.",
                "Already downloaded JADX/Apktool yourself? Just drop them "
                "into AMASA\\tools (tools\\jadx\\bin\\jadx.bat or the "
                "extracted tools\\jadx-<version>\\bin folder, and "
                "tools\\apktool\\apktool.bat + apktool.jar) - AMASA "
                "detects repo-local tools automatically before PATH, no "
                "PATH editing needed. Restart AMASA afterwards.",
                f"Manual fallback only if the script fails: Java via "
                f"winget, JADX from {JADX_RELEASES_URL}, Apktool from "
                f"{APKTOOL_INSTALL_URL} - see docs/INSTALL.md.",
            ],
        }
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
