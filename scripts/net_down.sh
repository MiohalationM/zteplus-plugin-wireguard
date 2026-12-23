#!/bin/sh
set -eu

# Idempotent cleanup for ZTEPlus WireGuard plugin network rules.

CHAIN_IN="ZTEPLUS_PLUG_WIREGUARD_IN"
CHAIN_FWD="ZTEPLUS_PLUG_WIREGUARD_FWD"
CHAIN_NAT="ZTEPLUS_PLUG_WIREGUARD_NAT"

if command -v iptables >/dev/null 2>&1; then
  while iptables -t filter -D INPUT -j "${CHAIN_IN}" >/dev/null 2>&1; do :; done
  while iptables -t filter -D FORWARD -j "${CHAIN_FWD}" >/dev/null 2>&1; do :; done
  while iptables -t nat -D POSTROUTING -j "${CHAIN_NAT}" >/dev/null 2>&1; do :; done
  iptables -t filter -F "${CHAIN_IN}" >/dev/null 2>&1 || true
  iptables -t filter -X "${CHAIN_IN}" >/dev/null 2>&1 || true
  iptables -t filter -F "${CHAIN_FWD}" >/dev/null 2>&1 || true
  iptables -t filter -X "${CHAIN_FWD}" >/dev/null 2>&1 || true
  iptables -t nat -F "${CHAIN_NAT}" >/dev/null 2>&1 || true
  iptables -t nat -X "${CHAIN_NAT}" >/dev/null 2>&1 || true
fi

if command -v ip6tables >/dev/null 2>&1; then
  while ip6tables -t filter -D INPUT -j "${CHAIN_IN}" >/dev/null 2>&1; do :; done
  ip6tables -t filter -F "${CHAIN_IN}" >/dev/null 2>&1 || true
  ip6tables -t filter -X "${CHAIN_IN}" >/dev/null 2>&1 || true
fi

SCRIPT_DIR="${0%/*}"
if [ "${SCRIPT_DIR}" = "$0" ]; then SCRIPT_DIR="."; fi
exec sh "${SCRIPT_DIR}/br0_fwd.sh" wireguard down
