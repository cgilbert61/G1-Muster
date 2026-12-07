#!/usr/bin/env bash
set -euo pipefail

echo "========================================================================"
echo "  G1 Muster — One-Click Linux/macOS Installer (G1163RT Security Labs)"
echo "========================================================================"

DATA_DIR="${HOME}/.g1-muster/data"
mkdir -p "${DATA_DIR}"

MUSTER_AUTH_TOKEN="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
printf '%s\n' "${MUSTER_AUTH_TOKEN}" > "${DATA_DIR}/gui-token.txt"
chmod 600 "${DATA_DIR}/gui-token.txt"

IMAGE="ghcr.io/cgilbert61/g1-muster:latest"

echo "[1/4] Pulling or building ${IMAGE}..."
if ! docker pull "${IMAGE}" 2>/dev/null; then
  echo "    Pull skipped/unavailable; building local FROM scratch image..."
  docker build -t "${IMAGE}" .
fi

echo "[2/4] Initializing dual-signed Ed25519 + ML-DSA-65 keys and seed KB..."
if [[ ! -f "${DATA_DIR}/muster-keys.json" ]]; then
  docker run --rm -v "${DATA_DIR}:/data:rw" "${IMAGE}" keygen \
    --out /data/muster-keys.json --pub /data/muster-pub.json
fi
if [[ ! -f "${DATA_DIR}/muster-kb.dsse.json" ]]; then
  docker run --rm -v "${DATA_DIR}:/data:rw" "${IMAGE}" kb sign-seed \
    --key /data/muster-keys.json --out /data/muster-kb.dsse.json
fi

echo "[3/4] Starting g1-muster-gui on http://127.0.0.1:8088 ..."
docker rm -f g1-muster-gui >/dev/null 2>&1 || true
docker run -d --name g1-muster-gui --restart unless-stopped \
  -p 127.0.0.1:8088:8080 \
  -v "${DATA_DIR}:/data:ro" \
  -v "${HOME}:/pc-home:ro" \
  "${IMAGE}" gui \
    --listen 0.0.0.0:8080 \
    --allow-remote \
    --auth-token "${MUSTER_AUTH_TOKEN}" \
    --key /data/muster-keys.json \
    --kb /data/muster-kb.dsse.json \
    --kb-pub /data/muster-pub.json

echo "[4/4] Polling health endpoint..."
for _ in $(seq 1 15); do
  if curl -fsS -H "Authorization: Bearer ${MUSTER_AUTH_TOKEN}" http://127.0.0.1:8088/api/health >/dev/null 2>&1; then
    echo ""
    echo "[READY] G1 Muster GUI is live at: http://127.0.0.1:8088"
    echo "[TOKEN] Bearer Token saved to:    ${DATA_DIR}/gui-token.txt"
    echo "[TOKEN] Value:                    ${MUSTER_AUTH_TOKEN}"
    exit 0
  fi
  sleep 1
done

echo "[WARN] Container started but health check did not respond within 15s. Check: docker logs g1-muster-gui"
exit 1
