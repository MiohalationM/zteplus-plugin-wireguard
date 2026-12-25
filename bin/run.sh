#!/bin/sh
set -eu

SCRIPT_DIR="${0%/*}"
if [ "${SCRIPT_DIR}" = "$0" ]; then SCRIPT_DIR="."; fi
PKG_DIR="${RPKG_PKG_DIR:-$(CDPATH= cd -- "${SCRIPT_DIR}/.." && pwd)}"
RUNTIME_DIR="${RPKG_RUNTIME_DIR:-/tmp/zteplus-wireguard}"
DATA_DIR="${RPKG_DATA_DIR:-$PKG_DIR/data}"
LAN_IP="${RPKG_LAN_IP:-192.168.5.1}"
PORT="${RPKG_ADMIN_PORT:-9114}"
LISTEN="127.0.0.1:${PORT}"

mkdir -p "${RUNTIME_DIR}" "${DATA_DIR}"
export GOMEMLIMIT="${GOMEMLIMIT:-32MiB}" GOMAXPROCS="${GOMAXPROCS:-1}"

# 1. Prefer RPKG v1.1 requires_pkg: zteplus-box runtime binary.
if [ -n "${RPKG_DEP_BIN:-}" ] && [ -x "$RPKG_DEP_BIN" ] && "$RPKG_DEP_BIN" --has wg-panel >/dev/null 2>&1; then
  exec "$RPKG_DEP_BIN" wg-panel \
    --listen "${LISTEN}" \
    --data-dir "${DATA_DIR}" \
    --runtime-dir "${RUNTIME_DIR}" \
    --lan-ip "${LAN_IP}"
fi
# 2. Prefer compact host binary with built-in applets.
if [ -n "${RPKG_BUILTIN_BOX:-}" ] && [ -x "$RPKG_BUILTIN_BOX" ] && "$RPKG_BUILTIN_BOX" --applet --has wg-panel >/dev/null 2>&1; then
  exec "$RPKG_BUILTIN_BOX" --applet wg-panel \
    --listen "${LISTEN}" \
    --data-dir "${DATA_DIR}" \
    --runtime-dir "${RUNTIME_DIR}" \
    --lan-ip "${LAN_IP}"
fi
# 3. Prefer host-provided shared multi-call binary.
if [ -n "${RPKG_SHARED_BOX:-}" ] && [ -x "$RPKG_SHARED_BOX" ] && "$RPKG_SHARED_BOX" --has wg-panel >/dev/null 2>&1; then
  exec "$RPKG_SHARED_BOX" wg-panel \
    --listen "${LISTEN}" \
    --data-dir "${DATA_DIR}" \
    --runtime-dir "${RUNTIME_DIR}" \
    --lan-ip "${LAN_IP}"
fi

# 4. Fallback to standalone bin/wg-panel.xz decompression.
SRC="${PKG_DIR}/bin/wg-panel.xz"
DST="${RUNTIME_DIR}/wg-panel"
STAMP="${RUNTIME_DIR}/wg-panel.stamp"

if [ ! -f "${SRC}" ]; then
  echo "wireguard: shared runtime unavailable and missing compressed binary ${SRC}" >&2
  exit 1
fi

# Without a working checksum applet always unpack the current payload.
calc_stamp() {
  for sum in sha256sum cksum md5sum; do
    if line="$("$sum" < "$1" 2>/dev/null)" && [ -n "$line" ]; then
      printf '%s\n' "${line%% *}"
      return 0
    fi
  done
}

try_xz() {
  "$@" "$SRC" > "$TMP" 2>/dev/null && [ -s "$TMP" ]
}

decompress_xz() {
  try_xz xzcat || try_xz xz -dc || try_xz unxz -c ||
    try_xz busybox xzcat || try_xz /lxc/lxclower/bin/busybox xzcat ||
    try_xz /bin/busybox xzcat
}

WANT_STAMP="$(calc_stamp "$SRC")"
CUR_STAMP=""
if [ -f "$STAMP" ]; then
  IFS= read -r CUR_STAMP < "$STAMP" || CUR_STAMP=""
fi

if [ -z "$WANT_STAMP" ] || [ ! -x "$DST" ] || [ ! -s "$DST" ] || [ "$CUR_STAMP" != "$WANT_STAMP" ]; then
  TMP="${DST}.tmp.$$"
  rm -f "$TMP"
  if ! decompress_xz; then
    rm -f "$TMP"
    echo "wireguard: unable to decompress ${SRC}" >&2
    exit 1
  fi
  chmod 0755 "$TMP"
  mv -f "$TMP" "$DST"
  printf '%s\n' "$WANT_STAMP" > "${STAMP}.tmp.$$"
  mv -f "${STAMP}.tmp.$$" "$STAMP"
fi

exec "${DST}" \
  --listen "${LISTEN}" \
  --data-dir "${DATA_DIR}" \
  --runtime-dir "${RUNTIME_DIR}" \
  --lan-ip "${LAN_IP}"
