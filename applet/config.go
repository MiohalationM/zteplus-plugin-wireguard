package applet

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"unicode"

	"rsc.io/qr"
)

const (
	flashFloorBytes   uint64 = 2_621_440 // 2.5 MiB hard router flash reserve
	flashMarginBytes  uint64 = 65_536    // 64 KiB write safety headroom
	defaultIfaceName         = "wg0"
	defaultListenPort        = 51820
	defaultTunnelCIDR        = "10.66.66.1/24"
	defaultMTU               = 1380
	minListenPort            = 1024
	maxListenPort            = 65535
	minMTU                   = 1280
	maxMTU                   = 1500
	onlineWindowSec   int64  = 180
	routeModeLAN             = "lan"
	routeModeAll             = "all"
)

var (
	ifaceNameRE = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)
	hostLabelRE = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$`)
)

// State holds persistent WireGuard server settings and client peer records.
type State struct {
	Enabled          bool   `json:"enabled"`
	IfaceName        string `json:"iface_name"`
	ListenPort       int    `json:"listen_port"`
	TunnelCIDR       string `json:"tunnel_cidr"`
	EndpointHost     string `json:"endpoint_host"`
	DNSServer        string `json:"dns_server"`
	MTU              int    `json:"mtu"`
	ServerPrivateKey string `json:"server_private_key"`
	ServerPublicKey  string `json:"server_public_key"`
	Peers            []Peer `json:"peers"`
}

// Peer stores a single WireGuard client configuration.
// PrivateKey and PresharedKey are persisted with mode 0600 so users can re-export QR codes,
// but they are never exposed by list/status APIs.
type Peer struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Enabled      bool   `json:"enabled"`
	Address      string `json:"address"`
	PrivateKey   string `json:"private_key"`
	PublicKey    string `json:"public_key"`
	PresharedKey string `json:"preshared_key,omitempty"`
	RouteMode    string `json:"route_mode"`
	CreatedAt    int64  `json:"created_at"`
}

// PeerView is the secret-free API projection returned for peer lists and mutations.
type PeerView struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	Enabled           bool   `json:"enabled"`
	Address           string `json:"address"`
	PublicKey         string `json:"public_key"`
	HasPresharedKey   bool   `json:"has_preshared_key"`
	RouteMode         string `json:"route_mode"`
	CreatedAt         int64  `json:"created_at"`
	Endpoint          string `json:"endpoint,omitempty"`
	LastHandshakeUnix int64  `json:"last_handshake_unix"`
	RxBytes           uint64 `json:"rx_bytes"`
	TxBytes           uint64 `json:"tx_bytes"`
	Online            bool   `json:"online"`
}

// StatusResponse is returned by GET /api/status (never contains private keys).
type StatusResponse struct {
	Running         bool   `json:"running"`
	TunUp           bool   `json:"tun_up"`
	Enabled         bool   `json:"enabled"`
	Interface       string `json:"interface"`
	ListenPort      int    `json:"listen_port"`
	TunnelCIDR      string `json:"tunnel_cidr"`
	TunnelSubnet    string `json:"tunnel_subnet"`
	EndpointHost    string `json:"endpoint_host"`
	DetectedIPv4    string `json:"detected_ipv4"`
	DetectedIPv6    string `json:"detected_ipv6"`
	LANCIDR         string `json:"lan_cidr"`
	ServerPublicKey string `json:"server_public_key"`
	DNSServer       string `json:"dns_server"`
	MTU             int    `json:"mtu"`
	PeerCount       int    `json:"peer_count"`
	OnlinePeers     int    `json:"online_peers"`
	TotalRxBytes    uint64 `json:"total_rx_bytes"`
	TotalTxBytes    uint64 `json:"total_tx_bytes"`
	LastError       string `json:"last_error,omitempty"`
}

// ServerUpdateRequest supports partial updates via PUT /api/server.
type ServerUpdateRequest struct {
	Enabled      *bool   `json:"enabled,omitempty"`
	ListenPort   *int    `json:"listen_port,omitempty"`
	TunnelCIDR   *string `json:"tunnel_cidr,omitempty"`
	EndpointHost *string `json:"endpoint_host,omitempty"`
	DNSServer    *string `json:"dns_server,omitempty"`
	MTU          *int    `json:"mtu,omitempty"`
}

// PeerCreateRequest represents POST /api/peers.
type PeerCreateRequest struct {
	Name      string `json:"name"`
	Address   string `json:"address,omitempty"`
	RouteMode string `json:"route_mode,omitempty"`
	Enabled   *bool  `json:"enabled,omitempty"`
	UsePSK    *bool  `json:"use_psk,omitempty"`
}

// PeerUpdateRequest represents PUT /api/peers/{id}.
type PeerUpdateRequest struct {
	Name      *string `json:"name,omitempty"`
	Address   *string `json:"address,omitempty"`
	RouteMode *string `json:"route_mode,omitempty"`
	Enabled   *bool   `json:"enabled,omitempty"`
}

// PeerConfigResponse is returned exclusively by GET /api/peers/{id}/config.
type PeerConfigResponse struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Filename        string `json:"filename"`
	Conf            string `json:"conf"`
	QRDataURI       string `json:"qr_data_uri"`
	EndpointMissing bool   `json:"endpoint_missing"`
}

func validateIfaceName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if !ifaceNameRE.MatchString(name) {
		return "", fmt.Errorf("无效网卡名 %q", name)
	}
	return name, nil
}

func validateListenPort(port int) error {
	if port < minListenPort || port > maxListenPort {
		return fmt.Errorf("UDP 端口必须在 %d–%d 之间", minListenPort, maxListenPort)
	}
	return nil
}

func validateMTU(mtu int) error {
	if mtu < minMTU || mtu > maxMTU {
		return fmt.Errorf("MTU 必须在 %d–%d 之间", minMTU, maxMTU)
	}
	return nil
}

func validateTunnelCIDR(raw string) (string, netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		return "", netip.Prefix{}, errors.New("隧道网段格式无效，例如 10.66.66.1/24")
	}
	if !p.Addr().Is4() {
		return "", netip.Prefix{}, errors.New("隧道网段当前仅支持 IPv4 CIDR，例如 10.66.66.1/24")
	}
	if p.Bits() < 8 || p.Bits() > 30 {
		return "", netip.Prefix{}, errors.New("隧道网段前缀长度必须在 /8–/30 之间")
	}
	network := p.Masked().Addr()
	broadcast := lastIPv4(p.Masked())
	if p.Addr() == network || p.Addr() == broadcast {
		return "", netip.Prefix{}, errors.New("隧道服务端 IP 不能为网络地址或广播地址")
	}
	return p.String(), p, nil
}

func validateEndpointHost(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if strings.ContainsAny(raw, " \t\r\n/\\?#") {
		return "", errors.New("公网访问地址不能包含空格、路径或换行")
	}
	// Accept bracketed IPv6 like [240e::1] and normalize to bare form for storage.
	unbracketed := raw
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		unbracketed = strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
	}
	if ip, err := netip.ParseAddr(unbracketed); err == nil {
		if ip.Zone() != "" {
			return "", errors.New("公网访问地址不能包含网卡区域后缀（%iface）")
		}
		return ip.String(), nil
	}
	if strings.Contains(unbracketed, ":") {
		return "", errors.New("公网访问地址仅填写域名或 IP，不要附带端口号")
	}
	if !hostLabelRE.MatchString(unbracketed) {
		return "", errors.New("公网访问地址格式无效，请填写域名或公网 IP")
	}
	return strings.ToLower(unbracketed), nil
}

func validateDNSServer(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	parts := strings.Split(raw, ",")
	normalized := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		ip, err := netip.ParseAddr(part)
		if err != nil {
			return "", fmt.Errorf("DNS 地址无效: %q", part)
		}
		normalized = append(normalized, ip.String())
	}
	if len(normalized) > 4 {
		return "", errors.New("DNS 服务器最多填写 4 个地址")
	}
	return strings.Join(normalized, ", "), nil
}

func validateRouteMode(raw string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(raw))
	if mode == "" {
		return routeModeLAN, nil
	}
	switch mode {
	case routeModeLAN, routeModeAll:
		return mode, nil
	default:
		return "", fmt.Errorf("不支持的访问模式 %q，仅支持 lan 或 all", raw)
	}
}

func validatePeerName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", errors.New("请填写设备名称")
	}
	if len([]rune(name)) > 48 {
		return "", errors.New("设备名称不能超过 48 个字符")
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", errors.New("设备名称不能包含控制字符")
		}
	}
	return name, nil
}

func lastIPv4(masked netip.Prefix) netip.Addr {
	b := masked.Addr().As4()
	bits := masked.Bits()
	hostBits := 32 - bits
	var mask uint32
	if hostBits >= 32 {
		mask = 0xFFFFFFFF
	} else {
		mask = (uint32(1) << hostBits) - 1
	}
	val := (uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])) | mask
	return netip.AddrFrom4([4]byte{byte(val >> 24), byte(val >> 16), byte(val >> 8), byte(val)})
}

func nextIPv4(addr netip.Addr) netip.Addr {
	b := addr.As4()
	val := (uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])) + 1
	return netip.AddrFrom4([4]byte{byte(val >> 24), byte(val >> 16), byte(val >> 8), byte(val)})
}

func normalizePeerAddress(raw string, tunnelPrefix netip.Prefix) (string, error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "/") {
		raw += "/32"
	}
	p, err := netip.ParsePrefix(raw)
	if err != nil || !p.Addr().Is4() || p.Bits() != 32 {
		return "", errors.New("客户端隧道 IP 必须为 IPv4 /32 地址，例如 10.66.66.2/32")
	}
	masked := tunnelPrefix.Masked()
	if !masked.Contains(p.Addr()) {
		return "", fmt.Errorf("客户端隧道 IP 必须位于隧道网段 %s 内", masked.String())
	}
	if p.Addr() == masked.Addr() || p.Addr() == lastIPv4(masked) {
		return "", errors.New("客户端隧道 IP 不能为网络地址或广播地址")
	}
	if p.Addr() == tunnelPrefix.Addr() {
		return "", errors.New("客户端隧道 IP 不能与服务端地址冲突")
	}
	return p.Addr().String() + "/32", nil
}

func allocatePeerAddress(tunnelPrefix netip.Prefix, peers []Peer, excludeID string) (string, error) {
	masked := tunnelPrefix.Masked()
	used := map[netip.Addr]bool{
		masked.Addr():       true,
		lastIPv4(masked):    true,
		tunnelPrefix.Addr(): true,
	}
	for _, peer := range peers {
		if peer.ID == excludeID {
			continue
		}
		if p, err := netip.ParsePrefix(peer.Address); err == nil {
			used[p.Addr()] = true
		}
	}
	// Prefer starting at .2 (or server+1) for readability, then wrap around if needed.
	broadcast := lastIPv4(masked)
	for cur := nextIPv4(masked.Addr()); cur != broadcast; cur = nextIPv4(cur) {
		if !used[cur] {
			return cur.String() + "/32", nil
		}
	}
	return "", fmt.Errorf("隧道网段 %s 已无可分配地址", masked.String())
}

// formatEndpoint formats host and port for WireGuard Endpoint, bracketing IPv6 addresses.
func formatEndpoint(host string, port int) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() {
		return fmt.Sprintf("[%s]:%d", ip.String(), port)
	}
	if strings.Contains(host, ":") {
		return fmt.Sprintf("[%s]:%d", host, port)
	}
	return fmt.Sprintf("%s:%d", host, port)
}

func allowedIPsForMode(mode, tunnelSubnet, lanCIDR string) string {
	if mode == routeModeAll {
		return "0.0.0.0/0"
	}
	parts := make([]string, 0, 2)
	if tunnelSubnet != "" {
		parts = append(parts, tunnelSubnet)
	}
	if lanCIDR != "" && lanCIDR != tunnelSubnet {
		parts = append(parts, lanCIDR)
	}
	if len(parts) == 0 {
		return "10.66.66.0/24, 192.168.5.0/24"
	}
	return strings.Join(parts, ", ")
}

func sanitizeConfFilename(name, id string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(name) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			lastDash = false
		case r == '-' || r == '_' || r == ' ':
			if b.Len() > 0 && !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
		}
		if b.Len() >= 28 {
			break
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		if len(id) > 6 {
			id = id[:6]
		}
		slug = id
	}
	if slug == "" {
		slug = "peer"
	}
	return "wg-" + slug + ".conf"
}

func buildClientConf(state State, peer Peer, lanCIDR string) (filename, conf string, endpointMissing bool, err error) {
	p, err := netip.ParsePrefix(state.TunnelCIDR)
	if err != nil {
		return "", "", false, fmt.Errorf("invalid server tunnel CIDR: %w", err)
	}
	tunnelSubnet := p.Masked().String()
	endpoint := formatEndpoint(state.EndpointHost, state.ListenPort)
	endpointMissing = endpoint == ""

	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", peer.PrivateKey)
	fmt.Fprintf(&b, "Address = %s\n", peer.Address)
	if dns := strings.TrimSpace(state.DNSServer); dns != "" {
		fmt.Fprintf(&b, "DNS = %s\n", dns)
	}
	if state.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", state.MTU)
	}

	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", state.ServerPublicKey)
	if peer.PresharedKey != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", peer.PresharedKey)
	}
	if endpoint != "" {
		fmt.Fprintf(&b, "Endpoint = %s\n", endpoint)
	}
	fmt.Fprintf(&b, "AllowedIPs = %s\n", allowedIPsForMode(peer.RouteMode, tunnelSubnet, lanCIDR))
	b.WriteString("PersistentKeepalive = 25\n")

	return sanitizeConfFilename(peer.Name, peer.ID), b.String(), endpointMissing, nil
}

// renderQRDataURI encodes content into a compact black-on-white SVG data URI (CSP safe).
func renderQRDataURI(content string) (string, error) {
	code, err := qr.Encode(content, qr.M)
	if err != nil {
		return "", fmt.Errorf("encode QR code: %w", err)
	}
	const quiet = 4
	total := code.Size + quiet*2

	var pathBuf bytes.Buffer
	for y := 0; y < code.Size; y++ {
		x := 0
		for x < code.Size {
			if !code.Black(x, y) {
				x++
				continue
			}
			run := 1
			for x+run < code.Size && code.Black(x+run, y) {
				run++
			}
			fmt.Fprintf(&pathBuf, "M%d %dh%dv1h-%dz", x+quiet, y+quiet, run, run)
			x += run
		}
	}

	svg := fmt.Sprintf(
		`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="280" height="280" shape-rendering="crispEdges"><rect width="%d" height="%d" fill="#ffffff"/><path d="%s" fill="#000000"/></svg>`,
		total, total, total, total, pathBuf.String(),
	)
	return "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(svg)), nil
}

func formatWGEnv(state State) string {
	enabled := "0"
	if state.Enabled {
		enabled = "1"
	}
	tunnelSubnet := state.TunnelCIDR
	if p, err := netip.ParsePrefix(state.TunnelCIDR); err == nil {
		tunnelSubnet = p.Masked().String()
	}
	return fmt.Sprintf(
		"ENABLED=%s\nIFACE=%s\nLISTEN_PORT=%d\nTUNNEL_CIDR=%s\nTUNNEL_SUBNET=%s\n",
		enabled,
		state.IfaceName,
		state.ListenPort,
		state.TunnelCIDR,
		tunnelSubnet,
	)
}
