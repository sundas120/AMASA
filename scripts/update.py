#!/usr/bin/env python3
"""amasa update: git pull --ff-only + reinstall venv deps.

Safe: refuses on dirty tree, never force-pulls. Usage:
  amasa update [--check] [--force]   (via launcher)
  python3 scripts/update.py [--check] [--force]
"""
from __future__ import annotations
import argparse, pathlib, subprocess, sys

REPO_URL = "https://github.com/sundas120/AMASA.git"
ROOT = pathlib.Path(__file__).resolve().parent.parent

def git(*args):
    p = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)
    return p.returncode, p.stdout.strip(), p.stderr.strip()

def version():
    init = ROOT / "amasa" / "__init__.py"
    for line in init.read_text().splitlines():
        if line.startswith("__version__"):
            return line.split("=")[1].strip().strip('"\'')
    return "unknown"

def main():
    ap = argparse.ArgumentParser(prog="amasa update")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    if not (ROOT / ".git").exists():
        print(f"Not a git clone: {ROOT}\nUpdate manually: git clone {REPO_URL} "
              "then ./install.sh"); return 1
    _, dirty, _ = git("status", "--porcelain")
    if dirty and not a.force:
        print("Working tree has local changes; refusing to update so nothing "
              "of yours is overwritten.\nCommit/stash first (git status), "
              "or: amasa update --force"); return 1
    _, local, _ = git("rev-parse", "--short", "HEAD")
    rc, out, _ = git("ls-remote", "origin", "refs/heads/main")
    if rc != 0 or not out:
        rc, out, _ = git("ls-remote", REPO_URL, "refs/heads/main")
    remote = out.split()[0][:12] if rc == 0 and out else None
    print(f"AMASA {version()} ({local}) -> latest {remote or 'unknown'}")
    available = bool(remote and local and not remote.startswith(local))
    if a.check:
        print("Update available: run `amasa update`" if available
              else "Already up to date."); return 0
    if remote and not available:
        print("Already up to date."); return 0
    ver_before = version()
    rc, out, err = git("pull", "--ff-only")
    if rc != 0:
        rc, out, err = git("pull", "--ff-only", REPO_URL, "main")
    if rc != 0:
        print(f"git pull failed:\n{err or out}\nNothing was changed."); return 1
    py = ROOT / ".venv" / "bin" / "python"
    if py.exists() and (ROOT / "requirements.txt").exists():
        p = subprocess.run([str(py), "-m", "pip", "install", "-q",
                            "-r", "requirements.txt"], cwd=ROOT)
        print("deps reinstalled" if p.returncode == 0 else "pip failed")
    _, after, _ = git("rev-parse", "--short", "HEAD")
    print(f"Updated: {ver_before} ({local}) -> {version()} ({after})")
    print("Restart AMASA (amasa / systemctl --user restart amasa) to use it.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
