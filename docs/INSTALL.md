# AMASA install guide — system requirements first

AMASA runs three engines: **JADX**, **Apktool** and **Androguard**.
Androguard is a Python package (installed by `pip install -r
requirements.txt`). **JADX and Apktool are system tools, not Python
packages** — pip cannot install them — and both need a **64-bit Java 11 or
later** runtime (Apktool itself needs Java 8+; current JADX needs Java 11+).

If JADX/Apktool/Java are missing, AMASA still starts and the Androguard
engine still runs, but the JADX and Apktool engines honestly report
**NOT EVALUATED** (never a fake "clean"). AMASA warns about this at startup
in the terminal and with a banner on the home/dashboard pages, with the
install route for your OS. Install the tools, restart AMASA, and re-upload
the APK so all three engines run.

## System requirements

| Requirement | Why | Installed by |
|---|---|---|
| Python 3.10+ | runs AMASA (Flask) | your OS / python.org |
| Flask, gunicorn, Androguard | web app + Androguard engine | `pip install -r requirements.txt` |
| JADX | decompiles DEX bytecode to Java source | system package / official download |
| Apktool | decodes manifest, resources and smali | system package / official download |
| Java 11+ (64-bit) | runtime required by JADX and Apktool | system package / JDK installer |

Verify everything in a **new** terminal after installing:

```bash
java -version
jadx --version
apktool --version
```

## Kali Linux / Debian / Ubuntu

```bash
sudo apt update
sudo apt install -y jadx apktool default-jre-headless python3-venv python3-pip git
git clone https://github.com/sundas120/AMASA.git
cd AMASA
./install.sh   # does the apt + venv + launcher steps for you on Kali/Debian
amasa          # then open http://127.0.0.1:5000
```

Other Linux distributions: install `jadx`, `apktool` and a Java 11+ runtime
with your package manager, or use the official downloads below and put both
tools on your `PATH`.

## Windows (PowerShell) — automatic, one command

JADX/Apktool do **not** have to be installed manually on Windows. From the
AMASA folder in PowerShell:

```powershell
git clone https://github.com/sundas120/AMASA.git
cd AMASA
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

`install.ps1` is idempotent (safe to re-run) and needs no administrator
rights. It automatically:

1. Finds Python 3.10+ (installs Python 3.12 with winget when missing and
   winget is available), creates `.venv`, and installs `requirements.txt`.
2. Finds 64-bit Java 11+; when missing/old it installs Eclipse Temurin 21
   JDK with `winget install --id EclipseAdoptium.Temurin.21.JDK -e`.
3. Downloads the latest **official** JADX release zip from
   <https://github.com/skylot/jadx/releases/latest> and the latest official
   Apktool jar from <https://github.com/iBotPeaches/Apktool/releases/latest>
   plus the official `apktool.bat` wrapper, into the repo-local
   `AMASA\tools` folder by default (override with
   `-ToolsDir "$env:LOCALAPPDATA\AMASA\tools"`). Downloads are
   checked against the SHA-256 digest from the GitHub release API when one
   is published; no mirrors are used.
4. Adds the JADX `bin` folder and the Apktool folder to your **user PATH**
   and verifies `java -version`, `jadx --version` and `apktool --version`,
   printing each version. Any failure stops with a clear error.

Useful options: `-Force` re-downloads JADX/Apktool even if already
available, `-ToolsDir <folder>` changes where they are installed
(default: repo-local `AMASA\tools`), `-SkipPythonDeps` skips the
`.venv`/`requirements.txt` step, `-SkipJava` only checks Java instead of
installing it.

### Already downloaded JADX/Apktool? Drop them in `AMASA\tools`

AMASA automatically detects repo-local tools **before** PATH, on every
OS. No PATH editing needed:

```
AMASA/tools/
  jadx/bin/jadx.bat            (jadx / jadx.cmd / jadx.exe also work)
  jadx-<version>/bin/jadx.bat  (official JADX zip extracted as-is)
  apktool/apktool.bat
  apktool/apktool.jar          (bare tools/apktool.jar also works)
```

Extract the official JADX zip into `tools/` and put `apktool.bat` +
`apktool.jar` in `tools/apktool/`, restart AMASA, and all three engines
run. Java 11+ is still required. Downloads in `tools/` are git-ignored.
Set `AMASA_TOOLS_DIR` to point AMASA at a different tools folder.
See [../tools/README.md](../tools/README.md).

After it finishes, open a **new** PowerShell window (PATH changes apply to
new windows) and run AMASA:

```powershell
cd AMASA
.\.venv\Scripts\Activate.ps1
python app.py
# open http://127.0.0.1:5000
```

Note: the `amasa` launcher and `amasa update` are Kali/Linux only. On
Windows update with `git pull` + re-run `.\install.ps1` (or
`python -m pip install -r requirements.txt`), and restart `python app.py`
afterwards.

### Windows manual fallback (only if install.ps1 fails)

1. **Java 11+ (64-bit):** `winget install --id EclipseAdoptium.Temurin.21.JDK -e`,
   then check `java -version` in a new PowerShell window.
2. **JADX:** download the latest `jadx-*.zip` from
   <https://github.com/skylot/jadx/releases/latest> and extract it into
   `AMASA\tools` (so `tools\jadx-<version>\bin\jadx.bat` exists) — AMASA
   detects it automatically. Or extract elsewhere, add its `bin` folder
   to your user PATH, and check `jadx --version` in a new PowerShell window.
3. **Apktool:** follow <https://apktool.org/docs/install/> — download
   `apktool.bat`
   (<https://raw.githubusercontent.com/iBotPeaches/Apktool/master/scripts/windows/apktool.bat>)
   and the latest Apktool jar, rename the jar to `apktool.jar`, and put
   both in `AMASA\tools\apktool` — AMASA detects them automatically. Or
   put them in another folder, add that folder to your user PATH, and
   check `apktool --version` in a new PowerShell window.

## macOS (Homebrew)

```bash
brew install jadx apktool openjdk
git clone https://github.com/sundas120/AMASA.git
cd AMASA
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
# open http://127.0.0.1:5000
```

No Homebrew yet? Install it from <https://brew.sh> first.

## Still seeing NOT EVALUATED?

- The tool is installed but not on the `PATH` of the terminal that started
  AMASA. Open a new terminal, run the three verify commands above, then
  restart AMASA from that terminal. Or drop the downloads into
  `AMASA\tools` (see above) — repo-local tools are detected before PATH.
- On Windows, `PATH` changes only apply to newly opened windows — close and
  re-run `python app.py` after editing Environment Variables.
- The home/dashboard banner names exactly which tool is missing on that
  machine and shows the install command/steps for the detected OS;
  `GET /healthz` also reports `system_tools.missing`.
