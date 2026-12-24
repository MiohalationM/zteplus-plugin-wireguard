#!/usr/bin/env bash
# Offline verification: shell syntax, JS syntax, Go race tests, dispatch tests, reproducible double-pack, and dual verification.
set -euo pipefail
umask 077

export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOTELEMETRY=off

PLUGIN_DIR="$(cd "$(dirname "$0")" && pwd)"
SCRATCH="$(mktemp -d)"
trap 'rm -rf -- "${SCRATCH}"' EXIT

echo "[1/4] Checking POSIX shell & JS syntax..."
for script in "${PLUGIN_DIR}/bin/run.sh" "${PLUGIN_DIR}"/scripts/*.sh; do
  sh -n "${script}"
done
for script in "${PLUGIN_DIR}/pack.sh" "${PLUGIN_DIR}/verify.sh"; do
  bash -n "${script}"
done
if command -v node >/dev/null 2>&1; then
  node --check "${PLUGIN_DIR}/applet/web/app.js"
fi

echo "[2/4] Running offline Go tests with -race..."
(
  cd "${PLUGIN_DIR}"
  test -z "$(gofmt -l .)"
  go vet ./...
  CGO_ENABLED=1 go test -race -count=1 ./...
)

echo "[3/4] Testing tri-mode wg-panel dispatch and packing twice..."
make_box() {
  local path="$1" tag="$2"
  cat >"${path}" <<SH
#!/bin/sh
if [ "\${1:-}" = "--has" ] && [ "\${2:-}" = "wg-panel" ]; then exit 0; fi
if [ "\${1:-}" = "--applet" ] && [ "\${2:-}" = "--has" ] && [ "\${3:-}" = "wg-panel" ]; then exit 0; fi
printf '%s:%s\n' "$tag" "\$*" >"${SCRATCH}/dispatch.out"
SH
  chmod 755 "${path}"
}
make_box "${SCRATCH}/dep-box" dep
make_box "${SCRATCH}/builtin-box" builtin
make_box "${SCRATCH}/shared-box" shared
RPKG_PKG_DIR="${SCRATCH}/fake-pkg" RPKG_RUNTIME_DIR="${SCRATCH}/fake-run" RPKG_DATA_DIR="${SCRATCH}/fake-data" \
  RPKG_ADMIN_PORT=19114 RPKG_DEP_BIN="${SCRATCH}/dep-box" RPKG_BUILTIN_BOX="${SCRATCH}/builtin-box" RPKG_SHARED_BOX="${SCRATCH}/shared-box" \
  sh "${PLUGIN_DIR}/bin/run.sh"
grep -q '^dep:wg-panel --listen 127.0.0.1:19114 ' "${SCRATCH}/dispatch.out"
RPKG_PKG_DIR="${SCRATCH}/fake-pkg" RPKG_RUNTIME_DIR="${SCRATCH}/fake-run" RPKG_DATA_DIR="${SCRATCH}/fake-data" \
  RPKG_ADMIN_PORT=19114 RPKG_BUILTIN_BOX="${SCRATCH}/builtin-box" RPKG_SHARED_BOX="${SCRATCH}/shared-box" \
  sh "${PLUGIN_DIR}/bin/run.sh"
grep -q '^builtin:--applet wg-panel --listen 127.0.0.1:19114 ' "${SCRATCH}/dispatch.out"
RPKG_PKG_DIR="${SCRATCH}/fake-pkg" RPKG_RUNTIME_DIR="${SCRATCH}/fake-run" RPKG_DATA_DIR="${SCRATCH}/fake-data" \
  RPKG_ADMIN_PORT=19114 RPKG_SHARED_BOX="${SCRATCH}/shared-box" \
  sh "${PLUGIN_DIR}/bin/run.sh"
grep -q '^shared:wg-panel --listen 127.0.0.1:19114 ' "${SCRATCH}/dispatch.out"

PYTHON="$(command -v python3)"
VER="$("${PYTHON}" -c 'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["version"])' "${PLUGIN_DIR}/manifest.json")"
OUT_A="${SCRATCH}/out-a"
OUT_B="${SCRATCH}/out-b"
bash "${PLUGIN_DIR}/pack.sh" --out-dir "${OUT_A}"
bash "${PLUGIN_DIR}/pack.sh" --out-dir "${OUT_B}"
cmp "${OUT_A}/wireguard-${VER}-arm64.rpkg" "${OUT_B}/wireguard-${VER}-arm64.rpkg"
cmp "${OUT_A}/wireguard-${VER}-arm64-shared.rpkg" "${OUT_B}/wireguard-${VER}-arm64-shared.rpkg"
if tar -tf "${OUT_A}/wireguard-${VER}-arm64-shared.rpkg" | grep -q 'wg-panel\.xz'; then
  echo "shared thin shell must not embed wg-panel.xz" >&2
  exit 1
fi

echo "[4/4] Reproducible check passed."
"${PYTHON}" -I -B -S - "${OUT_A}/wireguard-${VER}-arm64.rpkg" "${OUT_A}/wireguard-${VER}-arm64-shared.rpkg" <<'PY'
import hashlib
from pathlib import Path
import sys

for arg in sys.argv[1:]:
    p = Path(arg)
    raw = p.read_bytes()
    print(f"Verified deterministic {p.name}: {len(raw)} bytes, SHA-256 {hashlib.sha256(raw).hexdigest()}")
PY
