#!/usr/bin/env bash
set -euo pipefail

# AI-SOC Analyst — Auto-Update Script
# Checks for updates, pulls, migrates DB, restarts service

INSTALL_DIR="${INSTALL_DIR:-/opt/ai-soc-analyst}"
SERVICE_NAME="ai-soc-analyst"

echo "============================================"
echo "  AI-SOC Analyst — Auto-Update"
echo "============================================"

cd "$INSTALL_DIR"

# Check git availability
if ! command -v git &> /dev/null; then
    echo "ERROR: git not found"
    exit 1
fi

# Fetch latest
echo "[1/3] Checking for updates..."
git fetch origin
HEAD_HASH=$(git rev-parse HEAD)
UPSTREAM_HASH=$(git rev-parse @{u})

if [ "$HEAD_HASH" = "$UPSTREAM_HASH" ]; then
    echo "  Already up-to-date."
    exit 0
fi

echo "  Update available — pulling..."
git pull --ff-only

# Update Python deps
echo "[2/3] Updating dependencies..."
source venv/bin/activate
pip install -r incident-engine/requirements.txt -q
pip install fpdf2 -q

# Migrate DB (if Alembic is configured, run migrations)
# Otherwise SQLAlchemy will auto-create new tables on restart

# Build dashboard
echo "[3/3] Rebuilding dashboard..."
cd soc-dashboard
npm install --silent
npm run build
cd "$INSTALL_DIR"

# Restart service
echo "Restarting $SERVICE_NAME..."
sudo systemctl restart "$SERVICE_NAME"

echo "============================================"
echo "  Update complete! Service restarted."
echo "============================================"
