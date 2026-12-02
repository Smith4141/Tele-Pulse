#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

echo "=== Tele-Pulse Linux setup ==="
if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
  echo "ERROR: Install Node.js (LTS) and npm first: https://nodejs.org/"
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update
    sudo apt-get install -y python3 python3-venv python3-pip
  else
    echo "ERROR: python3 is missing. Install Python 3 using your Linux distribution's package manager."
    exit 1
  fi
fi

if [ ! -d .venv ]; then
  python3 -m venv .venv
fi
.venv/bin/python -m pip install --upgrade pip
if [ -f requirements.txt ]; then
  .venv/bin/python -m pip install -r requirements.txt
fi

npm install
if [ ! -f .env ] && [ -f .env.example ]; then
  cp .env.example .env
fi

echo
echo "Setup complete. Start the app with: npm run start"
