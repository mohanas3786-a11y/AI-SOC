#!/usr/bin/env bash
#
# verify_deployment.sh
# Build, launch, and sanity-check the incident-engine Docker container.
#
set -euo pipefail

IMAGE_TAG="incident-engine:v1"
CONTAINER_NAME="active-soc-engine"
HOST_PORT="8000"
CONTAINER_PORT="8000"
HEALTH_ENDPOINT="http://localhost:${HOST_PORT}/health"
MAX_ATTEMPTS=5
SLEEP_SECONDS=2

# Resolve the project root (directory where this script lives).
PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_ROOT"

# ── Pre-flight checks ──────────────────────────────────────────────────

if ! command -v docker &>/dev/null; then
    echo "[FATAL] docker is not installed or not on the PATH." >&2
    exit 1
fi

# ── Cleanup any lingering container ─────────────────────────────────────

if docker ps -a --format '{{.Names}}' | grep -qx "$CONTAINER_NAME"; then
    echo "[INFO] Stopping and removing existing container '${CONTAINER_NAME}'..."
    docker stop "$CONTAINER_NAME" >/dev/null 2>&1 || true
    docker rm "$CONTAINER_NAME" >/dev/null 2>&1 || true
    echo "[INFO] Container '${CONTAINER_NAME}' cleaned."
fi

# ── Build image ─────────────────────────────────────────────────────────

echo "[INFO] Building Docker image '${IMAGE_TAG}' from '${PROJECT_ROOT}'..."
docker build -t "$IMAGE_TAG" .
echo "[INFO] Build complete."

# ── Run container ───────────────────────────────────────────────────────

# Ensure a local output_artifacts directory exists for the volume mount.
mkdir -p output_artifacts

echo "[INFO] Starting container '${CONTAINER_NAME}'..."
docker run -d \
    --name "$CONTAINER_NAME" \
    -p "${HOST_PORT}:${CONTAINER_PORT}" \
    -v "$(pwd)/output_artifacts:/workspace/app/output_artifacts" \
    "$IMAGE_TAG"

echo "[INFO] Container started. Waiting for service to become healthy..."

# ── Health-check loop ───────────────────────────────────────────────────

ATTEMPT=1
while [ "$ATTEMPT" -le "$MAX_ATTEMPTS" ]; do
    echo "[INFO] Health check attempt ${ATTEMPT}/${MAX_ATTEMPTS}..."

    HTTP_RESPONSE=$(curl -s -o /dev/null -w "%{http_code}" "$HEALTH_ENDPOINT" 2>/dev/null || echo "000")
    BODY=$(curl -s "$HEALTH_ENDPOINT" 2>/dev/null || echo "")

    if [ "$HTTP_RESPONSE" = "200" ] && echo "$BODY" | grep -q '"ok"'; then
        echo ""
        echo "============================================"
        echo "  SUCCESS — incident-engine is running."
        echo "  Endpoint: http://localhost:${HOST_PORT}"
        echo "  Health:   ${HEALTH_ENDPOINT}"
        echo "============================================"
        exit 0
    fi

    if [ "$ATTEMPT" -lt "$MAX_ATTEMPTS" ]; then
        sleep "$SLEEP_SECONDS"
    fi
    ATTEMPT=$((ATTEMPT + 1))
done

# ── Failure — dump container logs ───────────────────────────────────────

echo ""
echo "[ERROR] Service did not become healthy within ${MAX_ATTEMPTS} attempts."
echo "[ERROR] Dumping container logs for '${CONTAINER_NAME}':"
echo "------------------------------------------------------------"
docker logs "$CONTAINER_NAME" 2>&1 || echo "(no logs captured)"
echo "------------------------------------------------------------"
exit 1
