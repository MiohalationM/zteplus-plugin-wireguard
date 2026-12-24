package applet

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
)

// PeerTelemetry contains live counters parsed from wireguard-go UAPI output.
type PeerTelemetry struct {
	PublicKey         string
	Endpoint          string
	LastHandshakeUnix int64
	RxBytes           uint64
	TxBytes           uint64
	Online            bool
}

// EngineStatus describes the current state of the userspace WireGuard tunnel.
type EngineStatus struct {
	TunUp     bool
	LastError string
	Peers     map[string]PeerTelemetry
}

// WGEngine abstracts the embedded wireguard-go device so tests run cleanly without /dev/net/tun.
type WGEngine interface {
	Apply(state State, fullReset bool) error
	Status() EngineStatus
	Close() error
}

// buildUAPI formats a full WireGuard UAPI configuration string for dev.IpcSet.
func buildUAPI(state State, replacePeers bool) (string, error) {
	return buildIncrementalUAPI(state, replacePeers, nil)
}

// buildIncrementalUAPI formats a UAPI update. When replacePeers is false, peers present in
// prevActiveHex that are no longer enabled are removed via remove=true without dropping
// unaffected active peer sessions.
func buildIncrementalUAPI(state State, replacePeers bool, prevActiveHex map[string]bool) (string, error) {
	privHex, err := base64KeyToHex(state.ServerPrivateKey)
	if err != nil {
		return "", fmt.Errorf("invalid server private key: %w", err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", privHex)
	fmt.Fprintf(&b, "listen_port=%d\n", state.ListenPort)
	if replacePeers {
		b.WriteString("replace_peers=true\n")
	}

	nextActive := make(map[string]bool, len(state.Peers))
	peerBlocks := make([]string, 0, len(state.Peers))
	for _, peer := range state.Peers {
		if !peer.Enabled {
			continue
		}
		pubHex, err := base64KeyToHex(peer.PublicKey)
		if err != nil {
			return "", fmt.Errorf("invalid peer %q public key: %w", peer.ID, err)
		}
		nextActive[pubHex] = true
		var pb strings.Builder
		fmt.Fprintf(&pb, "public_key=%s\n", pubHex)
		if peer.PresharedKey != "" {
			pskHex, err := base64KeyToHex(peer.PresharedKey)
			if err != nil {
				return "", fmt.Errorf("invalid peer %q preshared key: %w", peer.ID, err)
			}
			fmt.Fprintf(&pb, "preshared_key=%s\n", pskHex)
		} else {
			pb.WriteString("preshared_key=0000000000000000000000000000000000000000000000000000000000000000\n")
		}
		pb.WriteString("replace_allowed_ips=true\n")
		fmt.Fprintf(&pb, "allowed_ip=%s\n", peer.Address)
		peerBlocks = append(peerBlocks, pb.String())
	}

	if !replacePeers && len(prevActiveHex) > 0 {
		removed := make([]string, 0)
		for pubHex := range prevActiveHex {
			if !nextActive[pubHex] {
				removed = append(removed, pubHex)
			}
		}
		sort.Strings(removed)
		for _, pubHex := range removed {
			fmt.Fprintf(&b, "public_key=%s\nremove=true\n", pubHex)
		}
	}

	for _, blk := range peerBlocks {
		b.WriteString(blk)
	}
	return b.String(), nil
}

// parseUAPI parses wireguard-go IpcGet output into telemetry keyed by base64 public key.
func parseUAPI(raw string, nowUnix int64) map[string]PeerTelemetry {
	out := make(map[string]PeerTelemetry)
	var cur *PeerTelemetry
	flush := func() {
		if cur == nil || cur.PublicKey == "" {
			return
		}
		delta := nowUnix - cur.LastHandshakeUnix
		cur.Online = cur.LastHandshakeUnix > 0 && delta >= -60 && delta <= onlineWindowSec
		out[cur.PublicKey] = *cur
	}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			flush()
			pubB64, err := hexKeyToBase64(v)
			if err != nil {
				cur = nil
				continue
			}
			cur = &PeerTelemetry{PublicKey: pubB64}
		case "endpoint":
			if cur != nil {
				cur.Endpoint = v
			}
		case "last_handshake_time_sec":
			if cur != nil {
				if sec, err := strconv.ParseInt(v, 10, 64); err == nil {
					cur.LastHandshakeUnix = sec
				}
			}
		case "rx_bytes":
			if cur != nil {
				if n, err := strconv.ParseUint(v, 10, 64); err == nil {
					cur.RxBytes = n
				}
			}
		case "tx_bytes":
			if cur != nil {
				if n, err := strconv.ParseUint(v, 10, 64); err == nil {
					cur.TxBytes = n
				}
			}
		}
	}
	flush()
	return out
}

func activePeerHexSet(state State) map[string]bool {
	out := make(map[string]bool, len(state.Peers))
	for _, peer := range state.Peers {
		if !peer.Enabled {
			continue
		}
		if h, err := base64KeyToHex(peer.PublicKey); err == nil {
			out[h] = true
		}
	}
	return out
}

// networkInfo summarizes locally detectable addresses without outbound network requests.
type networkInfo struct {
	DetectedIPv4 string
	DetectedIPv6 string
	LANCIDR      string
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isSkippedInterface(name, wgIface string) bool {
	lower := strings.ToLower(name)
	if lower == "lo" || (wgIface != "" && lower == strings.ToLower(wgIface)) {
		return true
	}
	for _, prefix := range []string{"docker", "veth", "virbr", "tailscale", "tun", "tap", "wg"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func lanBridgeName() string {
	br := strings.TrimSpace(os.Getenv("RPKG_LAN_BRIDGE"))
	if br == "" {
		return "br0"
	}
	switch br {
	case ".", "..", "all", "default":
		return "br0"
	}
	if len(br) > 15 || strings.HasPrefix(br, "-") {
		return "br0"
	}
	for _, r := range br {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '.' || r == '-') {
			return "br0"
		}
	}
	return br
}

func detectNetworkInfo(lanIP, wgIface string) networkInfo {
	info := networkInfo{}
	lanAddr, lanErr := netip.ParseAddr(strings.TrimSpace(lanIP))
	hasLAN := lanErr == nil
	if hasLAN && lanAddr.Is4() {
		info.LANCIDR = netip.PrefixFrom(lanAddr, 24).Masked().String()
	} else {
		info.LANCIDR = "192.168.5.0/24"
	}
	lanBr := lanBridgeName()
	matchedLANBridge := false

	ifaces, err := net.Interfaces()
	if err != nil {
		return info
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		skipPublic := isSkippedInterface(iface.Name, wgIface)
		for _, raw := range addrs {
			ipNet, ok := raw.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			ones, bits := ipNet.Mask.Size()
			if hasLAN && addr == lanAddr && addr.Is4() && ones > 0 && bits == 32 {
				if iface.Name == lanBr {
					info.LANCIDR = netip.PrefixFrom(addr, ones).Masked().String()
					matchedLANBridge = true
				} else if !matchedLANBridge {
					info.LANCIDR = netip.PrefixFrom(addr, ones).Masked().String()
				}
			}
			if skipPublic {
				continue
			}
			if addr.Is4() && info.DetectedIPv4 == "" {
				if addr.IsGlobalUnicast() && !addr.IsPrivate() && !addr.IsLinkLocalUnicast() && !cgnatPrefix.Contains(addr) {
					info.DetectedIPv4 = addr.String()
				}
			}
			if addr.Is6() && info.DetectedIPv6 == "" {
				if addr.IsGlobalUnicast() && !addr.IsPrivate() && !addr.IsLinkLocalUnicast() {
					info.DetectedIPv6 = addr.String()
				}
			}
		}
	}
	return info
}
