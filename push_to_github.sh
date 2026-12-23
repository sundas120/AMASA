#!/usr/bin/env bash
# AMASA ko GitHub par push karne ki aik-command script.
# Istemaal: AMASA folder ke andar se chalao:
#   bash push_to_github.sh
# Sirf apna GitHub username likhna hoga. Push ke waqt GitHub password
# ki jagah Personal Access Token mangega (script khud bata degi kahan
# se banta hai) - token yahan kahin save nahi hota.
set -euo pipefail

cd "$(dirname "$0")"

if ! command -v git >/dev/null 2>&1; then
  echo "Git install nahi hai. Pehle ye chalao:  sudo apt install git"
  exit 1
fi

if [ ! -f app.py ] || [ ! -f render.yaml ]; then
  echo "Ye script AMASA folder ke andar se chalani hai (jahan app.py hai)."
  exit 1
fi

read -r -p "Apna GitHub username likho: " GH_USER
if [ -z "$GH_USER" ]; then
  echo "Username khaali hai, dobara chalao."
  exit 1
fi

# Git identity na ho to GitHub ki noreply email se set kar do,
# taake commit par 'tell me who you are' wala error na aaye.
if ! git config user.name >/dev/null 2>&1; then
  git config --global user.name "$GH_USER"
fi
if ! git config user.email >/dev/null 2>&1; then
  git config --global user.email "${GH_USER}@users.noreply.github.com"
fi

if [ ! -d .git ]; then
  git init -q
fi
git add .
if ! git diff --cached --quiet; then
  git commit -q -m "AMASA static analyzer"
  echo "Commit ho gaya."
else
  echo "Koi nayi tabdeeli nahi, purana commit hi push hoga."
fi
git branch -M main

REMOTE_URL="${AMASA_GITHUB_REMOTE:-https://github.com/${GH_USER}/AMASA.git}"
if git remote get-url origin >/dev/null 2>&1; then
  git remote set-url origin "$REMOTE_URL"
else
  git remote add origin "$REMOTE_URL"
fi

echo
echo "Ab code push ho raha hai: $REMOTE_URL"
echo "GitHub username pooche to '$GH_USER' likhna."
echo "Password pooche to apna password NAHI, Personal Access Token paste karna:"
echo "  GitHub -> Settings -> Developer settings -> Personal access tokens"
echo "  -> Tokens (classic) -> Generate new token -> 'repo' tick karo -> Generate"
echo "Token paste karte waqt screen par kuch nazar nahi aayega, ye normal hai."
echo

git push -u origin main

echo
echo "Ho gaya! Code GitHub par chala gaya: https://github.com/${GH_USER}/AMASA"
echo "Ab Render par: render.com -> GitHub se sign up -> New + -> Blueprint"
echo "-> AMASA repo select karo -> Apply. Kuch minute mein live link mil jayega."
