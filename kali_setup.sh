#!/usr/bin/env bash
set -euo pipefail

echo "[D-OSINT] Installing system packages..."
sudo apt update
sudo apt install -y python3 python3-venv python3-pip tor curl

echo "[D-OSINT] Preparing virtual environment..."
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

echo "[D-OSINT] Preparing environment file..."
if [[ ! -f .env ]]; then
  cp .env.example .env
fi

echo "[D-OSINT] Starting Tor service..."
sudo systemctl enable tor
sudo systemctl start tor

echo "[D-OSINT] Setup complete. Run: source .venv/bin/activate; streamlit run ui.py --server.address 0.0.0.0 --server.port 8501"
