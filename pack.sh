#!/usr/bin/env bash
# Deterministically builds, packs, and dual-verifies the official wireguard .rpkg plugin.
set -euo pipefail
umask 077

export GOTOOLCHAIN=local GOTELEMETRY=off

PLUGIN_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${PLUGIN_DIR}/../.." && pwd)"
OUT_PKG="${1:-${PLUGIN_DIR}/wireguard-1.0.0-arm64.rpkg}"
PUB_KEY="${RPKG_PUB_KEY:-}"
SIGN_KEY="${RPKG_SIGN_KEY:-}"

SCRATCH="$(mktemp -d)"
trap 'rm -rf -- "${SCRATCH}"' EXIT

PYTHON="$(command -v python3)"
command -v xz >/dev/null 2>&1 || { echo "pack.sh: xz is required" >&2; exit 1; }

echo "[1/4] Building rpkg CLI and arm64 wg-panel binary..."
(
  cd "${REPO_ROOT}/src/zteplus"
  GOPROXY=off GOSUMDB=off go build -trimpath -buildvcs=false -o "${SCRATCH}/rpkg" ./cmd/rpkg
)
(
  cd "${PLUGIN_DIR}"
  GOPROXY=off GOSUMDB=off CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build \
    -trimpath -buildvcs=false -ldflags="-s -w" -o "${SCRATCH}/wg-panel" ./cmd/wg-panel
)

echo "[2/4] Compressing binary with xz -9e --lzma2=dict=2MiB --check=crc32..."
xz -9e --lzma2=dict=2MiB --check=crc32 -c "${SCRATCH}/wg-panel" > "${SCRATCH}/wg-panel.xz"

echo "[3/4] Packing deterministic .rpkg archive..."
PACK_ARGS=(
  pack
  -manifest "${PLUGIN_DIR}/manifest.json"
  -format tar
  -asset "bin/run.sh=${PLUGIN_DIR}/bin/run.sh"
  -asset "bin/wg-panel.xz=${SCRATCH}/wg-panel.xz"
  -asset "scripts/net_up.sh=${PLUGIN_DIR}/scripts/net_up.sh"
  -asset "scripts/net_down.sh=${PLUGIN_DIR}/scripts/net_down.sh"
  -asset "scripts/status.sh=${PLUGIN_DIR}/scripts/status.sh"
  -asset "scripts/br0_fwd.sh=${PLUGIN_DIR}/scripts/br0_fwd.sh"
  -asset "THIRD_PARTY_LICENSES.txt=${PLUGIN_DIR}/THIRD_PARTY_LICENSES.txt"
  -asset "README.md=${PLUGIN_DIR}/README.md"
  -out "${OUT_PKG}"
)
if [[ -n "${SIGN_KEY}" ]]; then
  PACK_ARGS+=(-key "${SIGN_KEY}")
fi
"${SCRATCH}/rpkg" "${PACK_ARGS[@]}" > "${SCRATCH}/packed.json"

echo "[4/4] Dual-verifying with Go rpkg and Python verify_rpkg.py..."
GO_VERIFY_ARGS=(verify -in "${OUT_PKG}")
PY_VERIFY_ARGS=(--in "${OUT_PKG}")
if [[ -n "${PUB_KEY}" ]]; then
  GO_VERIFY_ARGS+=(-pub "${PUB_KEY}")
  PY_VERIFY_ARGS+=(--pub "${PUB_KEY}")
fi
"${SCRATCH}/rpkg" "${GO_VERIFY_ARGS[@]}" > "${SCRATCH}/go-verified.json"
env -i HOME="${SCRATCH}" PATH='' "${PYTHON}" -I -B -S \
  "${REPO_ROOT}/tools/verify_rpkg.py" "${PY_VERIFY_ARGS[@]}" > "${SCRATCH}/py-verified.json"

SIZE="$(wc -c < "${OUT_PKG}" | tr -d ' ')"
BIN_SIZE="$(wc -c < "${SCRATCH}/wg-panel" | tr -d ' ')"
XZ_SIZE="$(wc -c < "${SCRATCH}/wg-panel.xz" | tr -d ' ')"
echo "Packed ${OUT_PKG} (${SIZE} B; arm64 ELF ${BIN_SIZE} B, xz ${XZ_SIZE} B)"
