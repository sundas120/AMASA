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

## Windows (PowerShell)

1. **Java 11+ (64-bit)** — in PowerShell:

   ```powershell
   winget install --id EclipseAdoptium.Temurin.21.JDK -e
   ```

   Then open a **new** PowerShell window (so `PATH` refreshes) and check
   `java -version`.

2. **JADX** — download the latest `jadx-*.zip` from the official releases
   page <https://github.com/skylot/jadx/releases/latest>, extract it (for
   example to `C:\Tools\jadx`), and add its `bin` folder
   (`C:\Tools\jadx\bin`) to your user `PATH`
   (Settings → Environment Variables → Path → New). Check `jadx --version`
   in a new PowerShell window.

3. **Apktool** — follow the official guide
   <https://apktool.org/docs/install/>: download the Windows wrapper
   `apktool.bat`
   (<https://raw.githubusercontent.com/iBotPeaches/Apktool/master/scripts/windows/apktool.bat>)
   and the latest Apktool jar, rename the jar to `apktool.jar`, put both
   files in one folder (for example `C:\Tools\apktool`), and add that folder
   to your user `PATH`. Check `apktool --version` in a new PowerShell window.

4. **AMASA itself:**

   ```powershell
   git clone https://github.com/sundas120/AMASA.git
   cd AMASA
   python -m venv .venv
   .venv\Scripts\Activate.ps1
   python -m pip install -r requirements.txt
   python app.py
   # open http://127.0.0.1:5000
   ```

   Note: the `amasa` launcher and `amasa update` are Kali/Linux only. On
   Windows update with `git pull` + `python -m pip install -r
   requirements.txt`, and restart `python app.py` afterwards.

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
  restart AMASA from that terminal.
- On Windows, `PATH` changes only apply to newly opened windows — close and
  re-run `python app.py` after editing Environment Variables.
- The home/dashboard banner names exactly which tool is missing on that
  machine and shows the install command/steps for the detected OS;
  `GET /healthz` also reports `system_tools.missing`.
