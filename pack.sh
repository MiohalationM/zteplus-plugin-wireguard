#!/usr/bin/env bash
# Deterministically builds, packs, and dual-verifies the official wireguard .rpkg plugin.
# Supports --variant standalone|shared|both (default: both) and --out-dir <dir>.
set -euo pipefail
umask 077

export GOTOOLCHAIN=local GOTELEMETRY=off

PLUGIN_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="${ZTEPLUS_ROOT:-$(cd "${PLUGIN_DIR}/../.." && pwd)}"
PUB_KEY="${RPKG_PUB_KEY:-}"
SIGN_KEY="${RPKG_SIGN_KEY:-}"

VARIANT="both"
OUT_DIR=""
OUT_FILE=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --variant) VARIANT="${2:?missing --variant value}"; shift 2 ;;
    --out-dir) OUT_DIR="${2:?missing --out-dir value}"; shift 2 ;;
    *)
      if [[ -z "${OUT_FILE}" && -z "${OUT_DIR}" ]]; then
        OUT_FILE="$1"
        shift
      else
        echo "pack.sh: unknown argument: $1" >&2
        exit 2
      fi
      ;;
  esac
done

case "${VARIANT}" in
  standalone|shared|both) ;;
  *)
    echo "pack.sh: unsupported variant '${VARIANT}' (expected: standalone, shared, or both)" >&2
    exit 2
    ;;
esac

SCRATCH="$(mktemp -d)"
trap 'rm -rf -- "${SCRATCH}"' EXIT

PYTHON="$(command -v python3)"
command -v xz >/dev/null 2>&1 || { echo "pack.sh: xz is required" >&2; exit 1; }
VER="$("${PYTHON}" -c 'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["version"])' "${PLUGIN_DIR}/manifest.json")"

if [[ -n "${OUT_FILE}" && "${VARIANT}" == "both" ]]; then
  if [[ "${OUT_FILE}" == *.rpkg ]]; then
    VARIANT="standalone"
  else
    OUT_DIR="${OUT_FILE}"
    OUT_FILE=""
  fi
fi
if [[ -z "${OUT_DIR}" ]]; then
  OUT_DIR="${PLUGIN_DIR}"
fi

echo "[1/4] Building rpkg CLI..."
(
  cd "${REPO_ROOT}/src/zteplus"
  GOPROXY=off GOSUMDB=off go build -trimpath -buildvcs=false -o "${SCRATCH}/rpkg" ./cmd/rpkg
)

verify_pkg() {
  local label="$1"
  local out_pkg="$2"
  local go_verify=(verify -in "${out_pkg}")
  local py_verify=(--in "${out_pkg}")
  if [[ -n "${PUB_KEY}" ]]; then
    go_verify+=(-pub "${PUB_KEY}")
    py_verify+=(--pub "${PUB_KEY}")
  fi
  "${SCRATCH}/rpkg" "${go_verify[@]}" > "${SCRATCH}/go-verified-${label}.json"
  env -i HOME="${SCRATCH}" PATH='' "${PYTHON}" -I -B -S \
    "${REPO_ROOT}/tools/verify_rpkg.py" "${py_verify[@]}" > "${SCRATCH}/py-verified-${label}.json"
}

if [[ "${VARIANT}" == "standalone" || "${VARIANT}" == "both" ]]; then
  OUT_STANDALONE="${OUT_FILE:-${OUT_DIR}/wireguard-${VER}-arm64.rpkg}"
  mkdir -p "$(dirname "${OUT_STANDALONE}")"
  echo "[2/4] Building arm64 wg-panel binary and compressing with xz..."
  (
    cd "${PLUGIN_DIR}"
    GOPROXY=off GOSUMDB=off CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build \
      -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o "${SCRATCH}/wg-panel" ./cmd/wg-panel
  )
  xz -T1 -9e --lzma2=dict=2MiB --check=crc32 -c "${SCRATCH}/wg-panel" > "${SCRATCH}/wg-panel.xz"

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
    -out "${OUT_STANDALONE}"
  )
  if [[ -n "${SIGN_KEY}" ]]; then
    PACK_ARGS+=(-key "${SIGN_KEY}")
  fi
  "${SCRATCH}/rpkg" "${PACK_ARGS[@]}" > "${SCRATCH}/packed-standalone.json"
  verify_pkg "standalone" "${OUT_STANDALONE}"

  SIZE="$(wc -c < "${OUT_STANDALONE}" | tr -d ' ')"
  BIN_SIZE="$(wc -c < "${SCRATCH}/wg-panel" | tr -d ' ')"
  XZ_SIZE="$(wc -c < "${SCRATCH}/wg-panel.xz" | tr -d ' ')"
  echo "Packed [standalone] ${OUT_STANDALONE} (${SIZE} B; arm64 ELF ${BIN_SIZE} B, xz ${XZ_SIZE} B)"
  shasum -a 256 "${OUT_STANDALONE}"
fi

if [[ "${VARIANT}" == "shared" || "${VARIANT}" == "both" ]]; then
  OUT_SHARED="${OUT_DIR}/wireguard-${VER}-arm64-shared.rpkg"
  if [[ "${VARIANT}" == "shared" && -n "${OUT_FILE}" ]]; then
    OUT_SHARED="${OUT_FILE}"
  fi
  mkdir -p "$(dirname "${OUT_SHARED}")"
  SHARED_MANIFEST="${SCRATCH}/manifest-shared.json"
  "${PYTHON}" -I -B -S - "${PLUGIN_DIR}/manifest.json" "${SHARED_MANIFEST}" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    m = json.load(f)
m["min_host_version"] = "2.1.0"
m["requires_pkg"] = {
    "id": "zteplus-box",
    "min_version": "2.1.0",
    "repo": "MiohalationM/zteplus-plugin-box",
    "optional": False,
}
with open(sys.argv[2], "w", encoding="utf-8") as f:
    json.dump(m, f, indent=2, ensure_ascii=False)
    f.write("\n")
PY
  echo "[3/4] Packing deterministic shared thin-shell .rpkg (requires zteplus-box)..."
  PACK_ARGS=(
    pack
    -manifest "${SHARED_MANIFEST}"
    -format tar
    -asset "bin/run.sh=${PLUGIN_DIR}/bin/run.sh"
    -asset "scripts/net_up.sh=${PLUGIN_DIR}/scripts/net_up.sh"
    -asset "scripts/net_down.sh=${PLUGIN_DIR}/scripts/net_down.sh"
    -asset "scripts/status.sh=${PLUGIN_DIR}/scripts/status.sh"
    -asset "scripts/br0_fwd.sh=${PLUGIN_DIR}/scripts/br0_fwd.sh"
    -asset "THIRD_PARTY_LICENSES.txt=${PLUGIN_DIR}/THIRD_PARTY_LICENSES.txt"
    -asset "README.md=${PLUGIN_DIR}/README.md"
    -out "${OUT_SHARED}"
  )
  if [[ -n "${SIGN_KEY}" ]]; then
    PACK_ARGS+=(-key "${SIGN_KEY}")
  fi
  "${SCRATCH}/rpkg" "${PACK_ARGS[@]}" > "${SCRATCH}/packed-shared.json"
  echo "[4/4] Dual-verifying with Go rpkg and Python verify_rpkg.py..."
  verify_pkg "shared" "${OUT_SHARED}"

  SIZE="$(wc -c < "${OUT_SHARED}" | tr -d ' ')"
  echo "Packed [shared] ${OUT_SHARED} (${SIZE} B; thin shell, no wg-panel.xz)"
  shasum -a 256 "${OUT_SHARED}"
fi
