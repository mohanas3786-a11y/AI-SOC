#!/usr/bin/env bash
set -euo pipefail

# AI-SOC Analyst — Raspberry Pi / Debian Setup Script
# Usage: curl -fsSL https://raw.githubusercontent.com/yourorg/ai-soc-analyst/main/deploy/setup.sh | bash
# Or: bash deploy/setup.sh

REPO_URL="${REPO_URL:-https://github.com/anomalyco/ai-soc-analyst.git}"
INSTALL_DIR="${INSTALL_DIR:-/opt/ai-soc-analyst}"
PYTHON_VERSION="3.11"
NODE_VERSION="20"

echo "============================================"
echo "  AI-SOC Analyst — One-Click Setup"
echo "============================================"

# --- Prerequisites ---
echo "[1/6] Installing system dependencies..."
sudo apt-get update -qq
sudo apt-get install -y -qq \
    curl wget git build-essential \
    python3 python3-pip python3-venv \
    nodejs npm \
    iptables libpcap-dev \
    nginx sqlite3 \
    || { echo "Failed to install dependencies"; exit 1; }

# --- Clone / Update ---
echo "[2/6] Cloning repository..."
if [ -d "$INSTALL_DIR" ]; then
    echo "  Directory exists — pulling latest..."
    cd "$INSTALL_DIR"
    git pull
else
    sudo mkdir -p "$(dirname "$INSTALL_DIR")"
    sudo git clone "$REPO_URL" "$INSTALL_DIR"
fi
cd "$INSTALL_DIR"

# --- Python Environment ---
echo "[3/6] Setting up Python virtual environment..."
sudo python3 -m venv "$INSTALL_DIR/venv"
source "$INSTALL_DIR/venv/bin/activate"
pip install --upgrade pip setuptools wheel -q
cd incident-engine
pip install -r requirements.txt -q
pip install fpdf2 -q

# --- Dashboard Build ---
echo "[4/6] Building dashboard..."
cd "$INSTALL_DIR/soc-dashboard"
npm install --silent
npm run build

# --- Configuration ---
echo "[5/6] Running setup wizard..."
cd "$INSTALL_DIR"
if [ ! -f "$INSTALL_DIR/.env" ]; then
    python3 deploy/setup-wizard.py
else
    echo "  .env already exists — skipping"
fi

# --- Systemd Service ---
echo "[6/6] Installing systemd service..."
sudo cp "$INSTALL_DIR/deploy/ai-soc-analyst.service" /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable ai-soc-analyst
sudo systemctl start ai-soc-analyst

# --- Nginx ---
if command -v nginx &> /dev/null; then
    sudo cp "$INSTALL_DIR/deploy/nginx.conf" /etc/nginx/sites-available/ai-soc-analyst
    sudo ln -sf /etc/nginx/sites-available/ai-soc-analyst /etc/nginx/sites-enabled/
    sudo systemctl reload nginx || true
fi

echo "============================================"
echo "  Setup Complete!"
echo "  Backend:  http://$(hostname -I | awk '{print $1}'):8000"
echo "  Dashboard: http://$(hostname -I | awk '{print $1}')"
echo "  API Docs:  http://$(hostname -I | awk '{print $1}'):8000/docs"
echo "============================================"
