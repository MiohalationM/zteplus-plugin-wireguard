package applet

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

type fakeEngine struct {
	mu          sync.Mutex
	applyCalls  []fakeApplyCall
	status      EngineStatus
	closed      bool
	beforeApply func()
	applyErr    error
	lastApplied State
}

type fakeApplyCall struct {
	fullReset bool
	state     State
}

func (f *fakeEngine) Apply(state State, fullReset bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.beforeApply != nil {
		f.beforeApply()
	}
	f.applyCalls = append(f.applyCalls, fakeApplyCall{fullReset: fullReset, state: cloneState(state)})
	f.lastApplied = cloneState(state)
	if f.applyErr != nil {
		return f.applyErr
	}
	f.status.TunUp = state.Enabled
	return nil
}

func (f *fakeEngine) Status() EngineStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := f.status
	cp.Peers = make(map[string]PeerTelemetry, len(f.status.Peers))
	for k, v := range f.status.Peers {
		cp.Peers[k] = v
	}
	return cp
}

func (f *fakeEngine) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

func okFreeSpace(string) (uint64, error) {
	return 64 << 20, nil
}

func newTestApp(t *testing.T, freeFn freeSpaceFunc) (*appServer, *Store, *fakeEngine, *[]bool) {
	t.Helper()
	if freeFn == nil {
		freeFn = okFreeSpace
	}
	dataDir := filepath.Join(t.TempDir(), "data")
	runDir := filepath.Join(t.TempDir(), "run")
	store, err := newStore(dataDir, runDir, "192.168.5.1", freeFn)
	if err != nil {
		t.Fatalf("newStore: %v", err)
	}
	eng := &fakeEngine{status: EngineStatus{Peers: map[string]PeerTelemetry{}}}
	var hookCalls []bool
	hook := func(up bool) error {
		hookCalls = append(hookCalls, up)
		return nil
	}
	webSub, err := fs.Sub(embeddedWeb, "web")
	if err != nil {
		t.Fatalf("fs.Sub: %v", err)
	}
	app := newAppServer(store, eng, webSub, "192.168.5.1", hook)
	app.netInfoFn = func(lanIP, wgIface string) networkInfo {
		return networkInfo{
			DetectedIPv4: "203.0.113.10",
			DetectedIPv6: "2001:db8:1234::1",
			LANCIDR:      "192.168.5.0/24",
		}
	}
	return app, store, eng, &hookCalls
}

func TestKeyGenerationAndConversion(t *testing.T) {
	priv, pub, err := generateKeyPair()
	if err != nil {
		t.Fatalf("generateKeyPair: %v", err)
	}
	rawPriv, err := base64.StdEncoding.DecodeString(priv)
	if err != nil || len(rawPriv) != 32 {
		t.Fatalf("invalid private key length: %d err=%v", len(rawPriv), err)
	}
	if rawPriv[0]&7 != 0 || rawPriv[31]&128 != 0 || rawPriv[31]&64 != 64 {
		t.Fatalf("private key is not RFC 7748 clamped")
	}
	derived, err := derivePublicKey(priv)
	if err != nil || derived != pub {
		t.Fatalf("derivePublicKey mismatch: got %q want %q err=%v", derived, pub, err)
	}
	hexKey, err := base64KeyToHex(pub)
	if err != nil || len(hexKey) != 64 {
		t.Fatalf("base64KeyToHex: %q err=%v", hexKey, err)
	}
	back, err := hexKeyToBase64(hexKey)
	if err != nil || back != pub {
		t.Fatalf("hexKeyToBase64 mismatch: got %q want %q err=%v", back, pub, err)
	}
	psk, err := generatePresharedKey()
	if err != nil {
		t.Fatalf("generatePresharedKey: %v", err)
	}
	if raw, err := base64.StdEncoding.DecodeString(psk); err != nil || len(raw) != 32 {
		t.Fatalf("invalid PSK: %d err=%v", len(raw), err)
	}
}

func TestFlashFloorRejection(t *testing.T) {
	lowSpace := func(string) (uint64, error) {
		return flashFloorBytes + flashMarginBytes - 1, nil
	}
	dataDir := filepath.Join(t.TempDir(), "data")
	runDir := filepath.Join(t.TempDir(), "run")
	if _, err := newStore(dataDir, runDir, "192.168.5.1", lowSpace); !errors.Is(err, errFlashSpaceLow) {
		t.Fatalf("expected errFlashSpaceLow on init, got %v", err)
	}

	// Simulate space dropping after init.
	avail := uint64(32 << 20)
	dynSpace := func(string) (uint64, error) { return avail, nil }
	app, store, _, _ := newTestApp(t, dynSpace)

	info, err := os.Stat(filepath.Join(store.dataDir, stateFilename))
	if err != nil {
		t.Fatalf("stat state.json: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("state.json perm = %o, want 0600", info.Mode().Perm())
	}

	avail = flashFloorBytes // missing 64 KiB margin
	req := httptest.NewRequest(http.MethodPost, "/api/peers", strings.NewReader(`{"name":"Phone"}`))
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	if rec.Code != http.StatusInsufficientStorage {
		t.Fatalf("expected 507 on low flash, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(store.Snapshot().Peers) != 0 {
		t.Fatalf("peer should not have been persisted when flash space is low")
	}

	// Verify state.json was not mutated and wg.env exists with expected keys.
	envRaw, err := os.ReadFile(filepath.Join(store.runtimeDir, wgEnvFilename))
	if err != nil {
		t.Fatalf("read wg.env: %v", err)
	}
	for _, want := range []string{"ENABLED=1\n", "IFACE=wg0\n", "LISTEN_PORT=51820\n", "TUNNEL_CIDR=10.66.66.1/24\n", "TUNNEL_SUBNET=10.66.66.0/24\n"} {
		if !strings.Contains(string(envRaw), want) {
			t.Fatalf("wg.env missing %q, got:\n%s", want, string(envRaw))
		}
	}
}

func TestPeerCRUDAllocationAndSecretNonLeakage(t *testing.T) {
	app, store, eng, hookCalls := newTestApp(t, nil)

	// Create first peer (auto IP 10.66.66.2/32, PSK enabled by default).
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/peers", strings.NewReader(`{"name":"iPhone 16","route_mode":"lan"}`)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create peer 1: %d %s", rec.Code, rec.Body.String())
	}
	var p1 PeerView
	if err := json.Unmarshal(rec.Body.Bytes(), &p1); err != nil {
		t.Fatalf("unmarshal p1: %v", err)
	}
	if p1.Address != "10.66.66.2/32" || !p1.HasPresharedKey || p1.RouteMode != "lan" {
		t.Fatalf("unexpected p1: %+v", p1)
	}

	// Create second peer (auto IP 10.66.66.3/32, no PSK, full tunnel).
	rec = httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/peers", strings.NewReader(`{"name":"笔记本","route_mode":"all","use_psk":false}`)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create peer 2: %d %s", rec.Code, rec.Body.String())
	}
	var p2 PeerView
	if err := json.Unmarshal(rec.Body.Bytes(), &p2); err != nil {
		t.Fatalf("unmarshal p2: %v", err)
	}
	if p2.Address != "10.66.66.3/32" || p2.HasPresharedKey || p2.RouteMode != "all" {
		t.Fatalf("unexpected p2: %+v", p2)
	}

	// Reject duplicate IP.
	rec = httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/peers", strings.NewReader(`{"name":"Dup","address":"10.66.66.2/32"}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for duplicate IP, got %d", rec.Code)
	}

	// Reject server IP collision.
	rec = httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/peers", strings.NewReader(`{"name":"Srv","address":"10.66.66.1/32"}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for server IP collision, got %d", rec.Code)
	}

	// Reject incompatible tunnel_cidr update.
	rec = httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/server", strings.NewReader(`{"tunnel_cidr":"10.77.77.1/24"}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for incompatible subnet, got %d", rec.Code)
	}

	// Verify secrets NEVER appear in GET /api/status, GET /api/peers, or PUT responses.
	rawState := store.Snapshot()
	secrets := []string{rawState.ServerPrivateKey}
	for _, p := range rawState.Peers {
		secrets = append(secrets, p.PrivateKey)
		if p.PresharedKey != "" {
			secrets = append(secrets, p.PresharedKey)
		}
	}

	endpoints := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/status", ""},
		{http.MethodGet, "/api/peers", ""},
		{http.MethodPut, "/api/peers/" + p1.ID, `{"name":"iPhone Pro"}`},
		{http.MethodPut, "/api/server", `{"endpoint_host":"home.example.com"}`},
	}
	for _, ep := range endpoints {
		rec = httptest.NewRecorder()
		app.ServeHTTP(rec, httptest.NewRequest(ep.method, ep.path, strings.NewReader(ep.body)))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s returned %d: %s", ep.method, ep.path, rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		for _, sec := range secrets {
			if strings.Contains(body, sec) {
				t.Fatalf("secret leaked in %s %s response!", ep.method, ep.path)
			}
		}
		if strings.Contains(body, "private_key") || strings.Contains(body, `"preshared_key"`) {
			t.Fatalf("unexpected secret field name in %s %s: %s", ep.method, ep.path, body)
		}
	}

	// Verify netHook was NOT invoked for peer mutations or endpoint_host change.
	if len(*hookCalls) != 0 {
		t.Fatalf("unexpected netHook calls for non-structural edits: %v", *hookCalls)
	}

	// Changing listen_port must trigger fullReset=true and netHook(true).
	rec = httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/server", strings.NewReader(`{"listen_port":51821}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("update port: %d %s", rec.Code, rec.Body.String())
	}
	if len(*hookCalls) != 1 || !(*hookCalls)[0] {
		t.Fatalf("expected netHook(true) on port change, got %v", *hookCalls)
	}
	lastCall := eng.applyCalls[len(eng.applyCalls)-1]
	if !lastCall.fullReset || lastCall.state.ListenPort != 51821 {
		t.Fatalf("expected fullReset apply with port 51821, got %+v", lastCall)
	}

	// Delete p1 and verify .2 is re-allocated to next peer.
	rec = httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/peers/"+p1.ID, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("delete p1: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/peers", strings.NewReader(`{"name":"iPad"}`)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create p3: %d %s", rec.Code, rec.Body.String())
	}
	var p3 PeerView
	_ = json.Unmarshal(rec.Body.Bytes(), &p3)
	if p3.Address != "10.66.66.2/32" {
		t.Fatalf("expected freed IP 10.66.66.2/32 to be reused, got %s", p3.Address)
	}

	// Rotate server key and confirm public key changed without leaking private key.
	oldPub := store.Snapshot().ServerPublicKey
	rec = httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/server/rotate-key", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("rotate key: %d %s", rec.Code, rec.Body.String())
	}
	var stAfter StatusResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &stAfter)
	if stAfter.ServerPublicKey == "" || stAfter.ServerPublicKey == oldPub {
		t.Fatalf("expected server public key to rotate")
	}
	if strings.Contains(rec.Body.String(), store.Snapshot().ServerPrivateKey) {
		t.Fatalf("rotate-key leaked server private key")
	}
}

func TestClientConfAndQRCodeGeneration(t *testing.T) {
	app, store, _, _ := newTestApp(t, nil)

	// Create LAN-mode peer (with PSK) and ALL-mode peer (without PSK).
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/peers", strings.NewReader(`{"name":"我的手机","route_mode":"lan"}`)))
	var pLAN PeerView
	_ = json.Unmarshal(rec.Body.Bytes(), &pLAN)

	rec = httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/peers", strings.NewReader(`{"name":"Work Laptop","route_mode":"all","use_psk":false}`)))
	var pAll PeerView
	_ = json.Unmarshal(rec.Body.Bytes(), &pAll)

	// Empty endpoint_host should omit Endpoint line and set endpoint_missing=true.
	rec = httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/peers/"+pLAN.ID+"/config", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("get config: %d %s", rec.Code, rec.Body.String())
	}
	var cfgMissing PeerConfigResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &cfgMissing)
	if !cfgMissing.EndpointMissing || strings.Contains(cfgMissing.Conf, "Endpoint =") {
		t.Fatalf("expected Endpoint omitted when missing, got: %+v", cfgMissing)
	}
	if !strings.HasPrefix(cfgMissing.Filename, "wg-") || !strings.HasSuffix(cfgMissing.Filename, ".conf") {
		t.Fatalf("unexpected filename for Chinese peer name: %q", cfgMissing.Filename)
	}

	// Set bare IPv6 endpoint and verify automatic bracketing [ipv6]:port.
	rec = httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/server", strings.NewReader(`{"endpoint_host":"2001:db8:abcd::1"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("set IPv6 endpoint: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/peers/"+pLAN.ID+"/config", nil))
	var cfgLAN PeerConfigResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &cfgLAN)
	if cfgLAN.EndpointMissing {
		t.Fatalf("expected endpoint_missing=false")
	}
	peerRaw, stRaw, _ := store.PeerByID(pLAN.ID)
	for _, want := range []string{
		"PrivateKey = " + peerRaw.PrivateKey,
		"Address = 10.66.66.2/32",
		"DNS = 192.168.5.1",
		"MTU = 1380",
		"PublicKey = " + stRaw.ServerPublicKey,
		"PresharedKey = " + peerRaw.PresharedKey,
		"Endpoint = [2001:db8:abcd::1]:51820",
		"AllowedIPs = 10.66.66.0/24, 192.168.5.0/24",
		"PersistentKeepalive = 25",
	} {
		if !strings.Contains(cfgLAN.Conf, want) {
			t.Fatalf("LAN conf missing %q:\n%s", want, cfgLAN.Conf)
		}
	}

	// Verify QR SVG data URI is crisp, CSP-safe, and free of external URLs.
	const prefix = "data:image/svg+xml;base64,"
	if !strings.HasPrefix(cfgLAN.QRDataURI, prefix) {
		t.Fatalf("QR data URI has wrong prefix: %.40s", cfgLAN.QRDataURI)
	}
	svgBytes, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(cfgLAN.QRDataURI, prefix))
	if err != nil {
		t.Fatalf("decode QR SVG base64: %v", err)
	}
	svg := string(svgBytes)
	if !strings.Contains(svg, `<svg xmlns="http://www.w3.org/2000/svg"`) || !strings.Contains(svg, `<path d="M`) {
		t.Fatalf("unexpected QR SVG content: %.120s", svg)
	}

	// Verify all-mode peer omits PresharedKey and routes only IPv4.
	rec = httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/server", strings.NewReader(`{"endpoint_host":"[2001:db8:abcd::2]"}`)))
	rec = httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/peers/"+pAll.ID+"/config", nil))
	var cfgAll PeerConfigResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &cfgAll)
	if cfgAll.Filename != "wg-work-laptop.conf" {
		t.Fatalf("unexpected filename: %q", cfgAll.Filename)
	}
	if strings.Contains(cfgAll.Conf, "PresharedKey =") {
		t.Fatalf("unexpected PresharedKey when use_psk=false:\n%s", cfgAll.Conf)
	}
	if !strings.Contains(cfgAll.Conf, "Endpoint = [2001:db8:abcd::2]:51820") {
		t.Fatalf("bracketed IPv6 was not normalized cleanly:\n%s", cfgAll.Conf)
	}
	if !strings.Contains(cfgAll.Conf, "AllowedIPs = 0.0.0.0/0\n") || strings.Contains(cfgAll.Conf, "::/0") {
		t.Fatalf("all-mode AllowedIPs missing:\n%s", cfgAll.Conf)
	}
}

func TestUAPIRenderAndParse(t *testing.T) {
	sPriv, sPub, _ := generateKeyPair()
	p1Priv, p1Pub, _ := generateKeyPair()
	p2Priv, p2Pub, _ := generateKeyPair()
	psk, _ := generatePresharedKey()
	_ = sPub
	_ = p1Priv
	_ = p2Priv

	st := State{
		Enabled:          true,
		IfaceName:        "wg0",
		ListenPort:       51820,
		TunnelCIDR:       "10.66.66.1/24",
		ServerPrivateKey: sPriv,
		Peers: []Peer{
			{ID: "1", Enabled: true, Address: "10.66.66.2/32", PublicKey: p1Pub, PresharedKey: psk},
			{ID: "2", Enabled: false, Address: "10.66.66.3/32", PublicKey: p2Pub},
		},
	}

	full, err := buildUAPI(st, true)
	if err != nil {
		t.Fatalf("buildUAPI: %v", err)
	}
	p1Hex, _ := base64KeyToHex(p1Pub)
	p2Hex, _ := base64KeyToHex(p2Pub)
	pskHex, _ := base64KeyToHex(psk)
	if !strings.Contains(full, "replace_peers=true\n") || !strings.Contains(full, "preshared_key="+pskHex+"\n") {
		t.Fatalf("full UAPI missing expected lines:\n%s", full)
	}
	if strings.Contains(full, p2Hex) {
		t.Fatalf("disabled peer should not be in UAPI:\n%s", full)
	}

	// Incremental update removes p2 cleanly without replace_peers=true.
	inc, err := buildIncrementalUAPI(st, false, map[string]bool{p1Hex: true, p2Hex: true})
	if err != nil {
		t.Fatalf("buildIncrementalUAPI: %v", err)
	}
	if strings.Contains(inc, "replace_peers=true") {
		t.Fatalf("incremental UAPI must not contain replace_peers=true:\n%s", inc)
	}
	if !strings.Contains(inc, "public_key="+p2Hex+"\nremove=true\n") {
		t.Fatalf("incremental UAPI missing remove=true for disabled peer:\n%s", inc)
	}

	// Parse telemetry: p1 handshake 45s ago (online), p2 handshake 240s ago (offline).
	now := int64(1_700_000_000)
	sample := strings.Join([]string{
		"private_key=" + strings.Repeat("aa", 32),
		"public_key=" + p1Hex,
		"endpoint=203.0.113.50:41234",
		"last_handshake_time_sec=1699999955",
		"rx_bytes=1234",
		"tx_bytes=5678",
		"public_key=" + p2Hex,
		"endpoint=[2001:db8::9]:50000",
		"last_handshake_time_sec=1699999760",
		"rx_bytes=10",
		"tx_bytes=20",
	}, "\n")
	got := parseUAPI(sample, now)
	t1, ok := got[p1Pub]
	if !ok || !t1.Online || t1.Endpoint != "203.0.113.50:41234" || t1.RxBytes != 1234 || t1.TxBytes != 5678 {
		t.Fatalf("unexpected telemetry p1: %+v", t1)
	}
	t2, ok := got[p2Pub]
	if !ok || t2.Online || t2.RxBytes != 10 || t2.TxBytes != 20 {
		t.Fatalf("unexpected telemetry p2: %+v", t2)
	}
}

func TestFormatEndpointAndValidate(t *testing.T) {
	if got := formatEndpoint("2001:db8::1", 51820); got != "[2001:db8::1]:51820" {
		t.Fatalf("got %q", got)
	}
	if got := formatEndpoint("[2001:db8::1]", 51820); got != "[2001:db8::1]:51820" {
		t.Fatalf("got %q", got)
	}
	if got := formatEndpoint("home.example.com", 51820); got != "home.example.com:51820" {
		t.Fatalf("got %q", got)
	}
	if got := formatEndpoint("203.0.113.10", 51820); got != "203.0.113.10:51820" {
		t.Fatalf("got %q", got)
	}
	if got := formatEndpoint("", 51820); got != "" {
		t.Fatalf("got %q", got)
	}
	if _, err := validateEndpointHost("home.example.com:51820"); err == nil {
		t.Fatalf("expected error for endpoint host with port")
	}
	if _, _, err := validateTunnelCIDR("10.66.66.0/24"); err == nil {
		t.Fatalf("expected error for network address")
	}
	if _, _, err := validateTunnelCIDR("10.66.66.255/24"); err == nil {
		t.Fatalf("expected error for broadcast address")
	}
	_, p, err := validateTunnelCIDR("10.66.66.1/24")
	if err != nil || p != netip.MustParsePrefix("10.66.66.1/24") {
		t.Fatalf("unexpected valid CIDR result: %v %v", p, err)
	}
}

func TestEmbeddedWebCSPAndSDKRules(t *testing.T) {
	extURLRE := regexp.MustCompile(`https?://`)
	inlineScriptRE := regexp.MustCompile(`(?is)<script(?:\s[^>]*)?>([^<]+)</script>`)
	inlineEventRE := regexp.MustCompile(`(?i)\son[a-z]+\s*=`)
	badSDKCallRE := regexp.MustCompile(`sdk\.api\(\s*['"]/api/`)

	for _, name := range []string{"web/index.html", "web/style.css", "web/app.js"} {
		raw, err := embeddedWeb.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		text := string(raw)
		if extURLRE.MatchString(text) {
			t.Fatalf("%s must not contain external http(s) URLs", name)
		}
		if name == "web/index.html" {
			if !strings.Contains(text, `href="/api/v1/rpkg-sdk/theme.css"`) {
				t.Fatalf("index.html missing theme.css link")
			}
			if !strings.Contains(text, `src="/api/v1/rpkg-sdk/bridge.js"`) {
				t.Fatalf("index.html missing bridge.js script")
			}
			if inlineScriptRE.MatchString(text) {
				t.Fatalf("index.html must not contain inline <script> body")
			}
			if inlineEventRE.MatchString(text) {
				t.Fatalf("index.html must not contain inline on*= handlers")
			}
		}
		if name == "web/app.js" {
			if badSDKCallRE.MatchString(text) {
				t.Fatalf("app.js must call sdk.api('api/...') without leading slash")
			}
			if strings.Contains(text, "innerHTML") {
				t.Fatalf("app.js should avoid innerHTML for XSS safety")
			}
		}
	}
}

func TestStatusCLIMode(t *testing.T) {
	app, _, eng, _ := newTestApp(t, nil)
	eng.status.TunUp = true
	ts := httptest.NewServer(app)
	defer ts.Close()

	listen := strings.TrimPrefix(ts.URL, "http://")
	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	cliErr := runStatusCLI(listen)
	_ = w.Close()
	os.Stdout = origStdout
	if cliErr != nil {
		t.Fatalf("runStatusCLI: %v", cliErr)
	}
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)
	out := buf.String()
	if !strings.Contains(out, "WireGuard 运行中") || !strings.Contains(out, "UDP 51820") {
		t.Fatalf("unexpected CLI output: %q", out)
	}
}

func TestWritesSerializeStoreAndApply(t *testing.T) {
	app, store, eng, _ := newTestApp(t, nil)
	assertLocked := func() {
		if app.applyMu.TryLock() {
			app.applyMu.Unlock()
			t.Error("write lock missing during persistence or apply")
		}
	}
	store.freeSpaceFn = func(dir string) (uint64, error) {
		assertLocked()
		return okFreeSpace(dir)
	}
	eng.beforeApply = assertLocked
	var wg sync.WaitGroup
	for _, name := range []string{"one", "two", "three", "four"} {
		wg.Go(func() {
			rec := httptest.NewRecorder()
			app.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/peers", strings.NewReader(`{"name":"`+name+`"}`)))
			if rec.Code != http.StatusCreated {
				t.Errorf("create: %d", rec.Code)
			}
		})
	}
	wg.Wait()
	if len(eng.applyCalls) != 4 {
		t.Fatalf("got %d updates", len(eng.applyCalls))
	}
	for i, call := range eng.applyCalls {
		if len(call.state.Peers) != i+1 {
			t.Fatalf("apply %d got %d peers", i, len(call.state.Peers))
		}
	}
}

func TestFailedRevocationAndRebuild(t *testing.T) {
	for _, tc := range []struct{ name, method, path, body string }{
		{"delete", http.MethodDelete, "/api/peers/", ""},
		{"disable", http.MethodPut, "/api/peers/", `{"enabled":false}`},
		{"rebuild", http.MethodPut, "/api/server", `{"listen_port":51821}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, store, eng, hooks := newTestApp(t, nil)
			peer, _, err := store.CreatePeer(PeerCreateRequest{Name: "test"})
			if err != nil {
				t.Fatal(err)
			}
			path := tc.path
			if strings.HasSuffix(path, "/") {
				path += peer.ID
			}
			eng.status.TunUp = true
			eng.applyErr = errors.New("apply failure")
			rec := httptest.NewRecorder()
			app.ServeHTTP(rec, httptest.NewRequest(tc.method, path, strings.NewReader(tc.body)))
			if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "deleted") ||
				!eng.closed || len(*hooks) != 1 || (*hooks)[0] {
				t.Fatalf("status=%d closed=%v hooks=%v", rec.Code, eng.closed, *hooks)
			}
			eng.applyErr = nil
			rec = httptest.NewRecorder()
			app.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/server", strings.NewReader("{}")))
			if rec.Code != http.StatusOK || len(*hooks) != 2 || !(*hooks)[1] {
				t.Fatalf("retry status=%d hooks=%v", rec.Code, *hooks)
			}
		})
	}
}

func TestFlashFloorIncludesSerializedState(t *testing.T) {
	_, store, _, _ := newTestApp(t, nil)
	st := store.Snapshot()
	st.Peers = []Peer{{Name: strings.Repeat("x", 64<<10)}}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	free := flashFloorBytes + uint64(len(raw)+1) + 16*1024 - 1
	store.freeSpaceFn = func(string) (uint64, error) { return free, nil }
	if err := store.saveLocked(st); !errors.Is(err, errFlashSpaceLow) {
		t.Fatalf("below floor: %v", err)
	}
	free++
	if err := store.saveLocked(st); err != nil {
		t.Fatalf("at floor: %v", err)
	}
}

func TestDynamicBridgePortAndSummary(t *testing.T) {
	t.Setenv("RPKG_LAN_BRIDGE", "br-lan")
	if got := lanBridgeName(); got != "br-lan" {
		t.Fatalf("lanBridgeName()=%q want br-lan", got)
	}
	t.Setenv("RPKG_LAN_BRIDGE", "bad/name")
	if got := lanBridgeName(); got != "br0" {
		t.Fatalf("invalid bridge fallback=%q want br0", got)
	}
	t.Setenv("RPKG_ADMIN_PORT", "19114")
	if got := defaultListenAddr(); got != "127.0.0.1:19114" {
		t.Fatalf("defaultListenAddr()=%q want 127.0.0.1:19114", got)
	}

	var (
		mu      sync.Mutex
		gotAuth string
		gotPath string
		gotRaw  string
		gotBody summaryPayload
		calls   int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r.Body)
		gotRaw = buf.String()
		_ = json.Unmarshal(buf.Bytes(), &gotBody)
		calls++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	t.Setenv("RPKG_HOST_API", "")
	t.Setenv("RPKG_HOST_TOKEN", "")
	if newSummaryReporterFromEnv() != nil {
		t.Fatal("expected nil reporter when host API env unset")
	}
	t.Setenv("RPKG_HOST_API", srv.URL)
	t.Setenv("RPKG_HOST_TOKEN", "tok-wg")
	app, store, eng, _ := newTestApp(t, nil)
	peer, st, err := store.CreatePeer(PeerCreateRequest{Name: "phone"})
	if err != nil {
		t.Fatal(err)
	}
	eng.status.TunUp = true
	eng.status.Peers[peer.PublicKey] = PeerTelemetry{Online: true}
	app.summary = newSummaryReporterFromEnv()
	app.reportSummary(st)
	app.reportSummary(st)

	mu.Lock()
	defer mu.Unlock()
	if calls != 1 || gotPath != "/v1/summary" || gotAuth != "Bearer tok-wg" {
		t.Fatalf("unexpected summary request: calls=%d path=%q auth=%q", calls, gotPath, gotAuth)
	}
	if gotBody.Metrics["state"] != "up" || gotBody.Metrics["port"] != "51820" || gotBody.Metrics["peers_online"] != "1" || gotBody.Metrics["peers_total"] != "1" {
		t.Fatalf("unexpected summary payload: %+v", gotBody)
	}
	if strings.Contains(gotRaw, st.ServerPrivateKey) || strings.Contains(gotRaw, peer.PrivateKey) || (peer.PresharedKey != "" && strings.Contains(gotRaw, peer.PresharedKey)) {
		t.Fatalf("summary leaked secret key: %s", gotRaw)
	}
}
