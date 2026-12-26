#!/usr/bin/env bash
# AMASA installer for Kali Linux (also works on Debian/Ubuntu).
# Idempotent and non-destructive: safe to re-run. It never deletes your
# clone, scan data, or apt packages.
#
#   ./install.sh              install deps + .venv + `amasa` launcher
#   ./install.sh --service    also install+enable the systemd user service
#   ./install.sh --no-apt     skip apt (deps already installed / testing)
#
# Uninstall (manual, nothing is removed for you):
#   rm -f ~/.local/bin/amasa
#   systemctl --user disable --now amasa 2>/dev/null; rm -f ~/.config/systemd/user/amasa.service
#   rm -rf /path/to/AMASA        # the clone, including .venv and scan data
#   # apt packages (jadx, apktool, ...) are left installed on purpose.
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_SERVICE=0
SKIP_APT=0
for arg in "$@"; do
  case "$arg" in
    --service) INSTALL_SERVICE=1 ;;
    --no-apt) SKIP_APT=1 ;;
    -h|--help) sed -n '2,16p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $arg (try --help)" >&2; exit 2 ;;
  esac
done
[ "${AMASA_SKIP_APT:-0}" = "1" ] && SKIP_APT=1

# --- OS check ---------------------------------------------------------------
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  case " ${ID:-} ${ID_LIKE:-} " in
    *" kali "*|*" debian "*|*" ubuntu "*) echo "Detected: ${PRETTY_NAME:-$ID}" ;;
    *) echo "WARNING: AMASA targets Kali/Debian; detected '${PRETTY_NAME:-unknown}'. Continuing anyway." ;;
  esac
else
  echo "WARNING: no /etc/os-release found; AMASA targets Kali/Debian. Continuing anyway."
fi

# --- System dependencies ----------------------------------------------------
if [ "$SKIP_APT" = "1" ]; then
  echo "Skipping apt (--no-apt). Make sure jadx, apktool, a JRE and python3-venv are installed."
elif command -v apt-get >/dev/null 2>&1; then
  SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo"
  echo "Installing system packages (jadx apktool default-jre-headless python3 python3-venv python3-pip git)..."
  $SUDO apt-get update
  $SUDO apt-get install -y jadx apktool default-jre-headless python3 python3-venv python3-pip git
else
  echo "ERROR: apt-get not found. Install jadx, apktool, a JRE, python3-venv, python3-pip and git manually, then re-run with --no-apt." >&2
  exit 1
fi

# --- Python virtualenv ------------------------------------------------------
cd "$PROJECT_DIR"
if [ ! -x .venv/bin/python ]; then
  echo "Creating virtualenv in $PROJECT_DIR/.venv ..."
  python3 -m venv .venv
fi
.venv/bin/python -m pip install --upgrade pip
if [ -f requirements.txt ]; then
  .venv/bin/python -m pip install -r requirements.txt
fi

# --- Launcher: ~/.local/bin/amasa -------------------------------------------
mkdir -p "$HOME/.local/bin"
cat > "$HOME/.local/bin/amasa" <<LAUNCHER
#!/usr/bin/env bash
# AMASA launcher (installed by $PROJECT_DIR/install.sh)
set -e
PROJECT_DIR="\${AMASA_HOME:-$PROJECT_DIR}"
if [ "\${1:-}" = "update" ]; then
  shift; cd "\$PROJECT_DIR"
  if [ -x .venv/bin/python ]; then exec .venv/bin/python scripts/update.py "\$@";
  else exec python3 scripts/update.py "\$@"; fi
fi
if [ "\${1:-}" = "--version" ] || [ "\${1:-}" = "version" ]; then
  cd "\$PROJECT_DIR"; python3 -c "from amasa import __version__; print('amasa', __version__)"; exit 0
fi
if [ "\${1:-}" = "--help" ] || [ "\${1:-}" = "-h" ]; then
  echo "Usage: amasa            start the AMASA dashboard"
  echo "       amasa update     update AMASA from GitHub"
  echo "       amasa --version  show version"
  echo "       HOST=0.0.0.0 PORT=5000 amasa   custom bind address/port"
  echo "Project: \$PROJECT_DIR"
  exit 0
fi
cd "\$PROJECT_DIR"
export HOST="\${HOST:-127.0.0.1}"
export PORT="\${PORT:-5000}"
echo "AMASA dashboard: http://\$HOST:\$PORT  (Ctrl+C to stop)"
if [ -x .venv/bin/python ]; then
  exec .venv/bin/python app.py "\$@"
else
  echo "WARNING: .venv not found, falling back to system python3. Re-run ./install.sh." >&2
  exec python3 app.py "\$@"
fi
LAUNCHER
chmod +x "$HOME/.local/bin/amasa"
echo "Installed launcher: $HOME/.local/bin/amasa"

case ":$PATH:" in
  *":$HOME/.local/bin:"*) ;;
  *) echo "NOTE: ~/.local/bin is not on your PATH. Add this to ~/.bashrc (or ~/.zshrc) and open a new terminal:"
     echo '  export PATH="$HOME/.local/bin:$PATH"' ;;
esac

# --- Optional systemd user service ------------------------------------------
if [ "$INSTALL_SERVICE" = "0" ] && [ -t 0 ] && [ -f "$PROJECT_DIR/amasa.service" ]; then
  printf 'Install AMASA as a systemd user service (starts on login)? [y/N] '
  read -r reply || reply=""
  case "$reply" in y|Y|yes|YES) INSTALL_SERVICE=1 ;; esac
fi
if [ "$INSTALL_SERVICE" = "1" ]; then
  mkdir -p "$HOME/.config/systemd/user"
  sed "s|__AMASA_DIR__|$PROJECT_DIR|g" "$PROJECT_DIR/amasa.service" \
    > "$HOME/.config/systemd/user/amasa.service"
  systemctl --user daemon-reload
  systemctl --user enable --now amasa.service
  echo "Service installed and started: systemctl --user status amasa"
  echo "Dashboard: http://127.0.0.1:5000"
fi

cat <<EOF

AMASA installed. Run it like any other Kali tool:

  amasa
  # then open http://127.0.0.1:5000

Custom address/port:  HOST=0.0.0.0 PORT=8080 amasa
Uninstall: see the header of install.sh (rm ~/.local/bin/amasa + delete this clone).
EOF
