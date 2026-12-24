#!/bin/sh
set -eu

LAN_BR="${RPKG_LAN_BRIDGE:-br0}"
# Reject special sysctl directories as well as invalid interface names.
case "$LAN_BR" in
  .|..|all|default|-*|*[!a-zA-Z0-9_.-]*|????????????????*)
    echo "invalid RPKG_LAN_BRIDGE" >&2
    exit 1
    ;;
esac

# Privileged network setup for ZTEPlus WireGuard plugin.
# IMPORTANT: NEVER mutate global /proc/sys/net/ipv4/ip_forward (preserves ZTE FFE offload).
# Uses legacy iptables 1.4.13 compatible syntax (no -m conntrack, no --comment, no -w).

RUNTIME_DIR="${RPKG_RUNTIME_DIR:-/tmp/zteplus-wireguard}"
ENV_FILE="${RUNTIME_DIR}/wg.env"
SCRIPT_DIR="${0%/*}"
if [ "${SCRIPT_DIR}" = "$0" ]; then SCRIPT_DIR="."; fi

CHAIN_IN="ZTEPLUS_PLUG_WIREGUARD_IN"
CHAIN_FWD="ZTEPLUS_PLUG_WIREGUARD_FWD"
CHAIN_NAT="ZTEPLUS_PLUG_WIREGUARD_NAT"

IFACE="wg0"
LISTEN_PORT="51820"
TUNNEL_CIDR="10.66.66.1/24"
TUNNEL_SUBNET="10.66.66.0/24"
ENABLED="1"

valid_iface() {
  case "$1" in
    ""|.|..|all|default|-*|*[!a-zA-Z0-9_.-]*|????????????????*) return 1 ;;
    *) return 0 ;;
  esac
}

valid_port() {
  case "$1" in
    ""|*[!0-9]*) return 1 ;;
  esac
  [ "$1" -ge 1024 ] && [ "$1" -le 65535 ]
}

valid_cidr() {
  case "$1" in
    ""|*[!0-9./]*) return 1 ;;
    */*) return 0 ;;
    *) return 1 ;;
  esac
}

load_env() {
  [ -f "${ENV_FILE}" ] || return 0
  cr="$(printf '\r')"
  while IFS='=' read -r k v; do
    v="${v%"$cr"}"
    case "${k}" in
      IFACE)
        if valid_iface "${v}"; then IFACE="${v}"; fi
        ;;
      LISTEN_PORT)
        if valid_port "${v}"; then LISTEN_PORT="${v}"; fi
        ;;
      TUNNEL_CIDR)
        if valid_cidr "${v}"; then TUNNEL_CIDR="${v}"; fi
        ;;
      TUNNEL_SUBNET)
        if valid_cidr "${v}"; then TUNNEL_SUBNET="${v}"; fi
        ;;
      ENABLED)
        case "${v}" in
          0|1) ENABLED="${v}" ;;
        esac
        ;;
    esac
  done < "${ENV_FILE}"
}

ipt() {
  if command -v iptables >/dev/null 2>&1; then
    iptables "$@"
  fi
}

ip6t() {
  if command -v ip6tables >/dev/null 2>&1; then
    ip6tables "$@"
  fi
}

cleanup_chains() {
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
}

# Wait briefly for daemon to write wg.env and bring up the TUN interface (bounded well within 15s host timeout).
i=0
while [ ! -f "${ENV_FILE}" ] && [ "${i}" -lt 3 ]; do
  sleep 1
  i=$((i + 1))
done
load_env

if [ "${ENABLED}" = "0" ]; then
  exec sh "${SCRIPT_DIR}/net_down.sh"
fi

# Fallback subnet calculation when wg.env only provides TUNNEL_CIDR.
case "${TUNNEL_SUBNET}" in
  ""|*[!0-9./]*)
    TUNNEL_SUBNET="${TUNNEL_CIDR}"
    ;;
esac

# Wait up to 5s for /sys/class/net/${IFACE}.
i=0
while [ ! -d "/sys/class/net/${IFACE}" ] && [ "${i}" -lt 5 ]; do
  sleep 1
  i=$((i + 1))
done

if [ ! -d "/sys/class/net/${IFACE}" ]; then
  echo "wireguard: ${IFACE} not ready, removing stale rules" >&2
  sh "${SCRIPT_DIR}/net_down.sh"
  exit 1
fi

# Per-interface forwarding only (never modify global /proc/sys/net/ipv4/ip_forward).
if [ -w "/proc/sys/net/ipv4/conf/${IFACE}/forwarding" ]; then
  echo 1 > "/proc/sys/net/ipv4/conf/${IFACE}/forwarding" 2>/dev/null || true
fi
if [ -w "/proc/sys/net/ipv4/conf/${IFACE}/rp_filter" ]; then
  echo 0 > "/proc/sys/net/ipv4/conf/${IFACE}/rp_filter" 2>/dev/null || true
fi
sh "${SCRIPT_DIR}/br0_fwd.sh" wireguard up

# Rebuild dedicated chains idempotently.
cleanup_chains

if command -v iptables >/dev/null 2>&1; then
  ipt -t filter -N "${CHAIN_IN}"
  ipt -t filter -A "${CHAIN_IN}" -p udp --dport "${LISTEN_PORT}" -j ACCEPT
  ipt -t filter -A "${CHAIN_IN}" -i "${IFACE}" -j ACCEPT
  ipt -t filter -I INPUT 1 -j "${CHAIN_IN}"

  ipt -t filter -N "${CHAIN_FWD}"
  ipt -t filter -A "${CHAIN_FWD}" -i "${IFACE}" -o "${LAN_BR}" -j ACCEPT
  ipt -t filter -A "${CHAIN_FWD}" -i "${LAN_BR}" -o "${IFACE}" -m state --state RELATED,ESTABLISHED -j ACCEPT
  ipt -t filter -A "${CHAIN_FWD}" -i "${IFACE}" -j ACCEPT
  ipt -t filter -A "${CHAIN_FWD}" -o "${IFACE}" -m state --state RELATED,ESTABLISHED -j ACCEPT
  ipt -t filter -I FORWARD 1 -j "${CHAIN_FWD}"

  ipt -t nat -N "${CHAIN_NAT}"
  ipt -t nat -A "${CHAIN_NAT}" -s "${TUNNEL_SUBNET}" -o "${LAN_BR}" -j MASQUERADE
  ipt -t nat -A "${CHAIN_NAT}" -s "${TUNNEL_SUBNET}" ! -o "${IFACE}" -j MASQUERADE
  ipt -t nat -I POSTROUTING 1 -j "${CHAIN_NAT}"
fi

# Allow remote IPv6 clients to reach the UDP endpoint when ip6tables is present.
if command -v ip6tables >/dev/null 2>&1; then
  if ip6t -t filter -N "${CHAIN_IN}" >/dev/null 2>&1; then
    ip6t -t filter -A "${CHAIN_IN}" -p udp --dport "${LISTEN_PORT}" -j ACCEPT >/dev/null 2>&1 || true
    ip6t -t filter -A "${CHAIN_IN}" -i "${IFACE}" -j ACCEPT >/dev/null 2>&1 || true
    ip6t -t filter -I INPUT 1 -j "${CHAIN_IN}" >/dev/null 2>&1 || true
  fi
fi

exit 0
