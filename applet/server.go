package applet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const maxJSONBodyBytes = 64 << 10

type netHookFunc func(up bool) error

type appServer struct {
	store     *Store
	engine    WGEngine
	webFS     fs.FS
	lanIP     string
	netInfoFn func(lanIP, wgIface string) networkInfo
	netHookFn netHookFunc
	summary   *summaryReporter

	applyMu   sync.Mutex
	lastError string
	mux       *http.ServeMux
}

func defaultNetHook(runtimeDir string) netHookFunc {
	pkgDir := os.Getenv("RPKG_PKG_DIR")
	return func(up bool) error {
		if runtime.GOOS != "linux" || pkgDir == "" {
			return nil
		}
		scriptName := "net_down.sh"
		if up {
			scriptName = "net_up.sh"
		}
		scriptPath := filepath.Join(pkgDir, "scripts", scriptName)
		if _, err := os.Stat(scriptPath); err != nil {
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/bin/sh", scriptPath)
		cmd.Env = append(os.Environ(), "RPKG_RUNTIME_DIR="+runtimeDir)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s failed: %w (%s)", scriptName, err, strings.TrimSpace(string(out)))
		}
		return nil
	}
}

func newAppServer(store *Store, engine WGEngine, webFS fs.FS, lanIP string, netHookFn netHookFunc) *appServer {
	s := &appServer{
		store:     store,
		engine:    engine,
		webFS:     webFS,
		lanIP:     lanIP,
		netInfoFn: detectNetworkInfo,
		netHookFn: netHookFn,
		summary:   newSummaryReporterFromEnv(),
		mux:       http.NewServeMux(),
	}
	s.routes()
	return s
}

func (s *appServer) routes() {
	s.mux.HandleFunc("GET /api/status", s.handleStatus)
	s.mux.HandleFunc("PUT /api/server", s.handleUpdateServer)
	s.mux.HandleFunc("POST /api/server/rotate-key", s.handleRotateKey)
	s.mux.HandleFunc("GET /api/peers", s.handleListPeers)
	s.mux.HandleFunc("POST /api/peers", s.handleCreatePeer)
	s.mux.HandleFunc("PUT /api/peers/{id}", s.handleUpdatePeer)
	s.mux.HandleFunc("DELETE /api/peers/{id}", s.handleDeletePeer)
	s.mux.HandleFunc("GET /api/peers/{id}/config", s.handlePeerConfig)
	if s.webFS != nil {
		s.mux.Handle("/", http.FileServer(http.FS(s.webFS)))
	}
}

func (s *appServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if strings.HasPrefix(r.URL.Path, "/api/") {
		w.Header().Set("Cache-Control", "no-store")
	}
	s.mux.ServeHTTP(w, r)
}

var errApply = errors.New("配置已保存，但应用失败")

type applyMode int

const (
	applyStartup applyMode = iota
	applyRebuild
	applyIncremental
	applyRevoke
)

// The caller holds applyMu from before the Store mutation through the last hook.
// At startup the host runs net_up itself, before HTTP writes can begin.
func (s *appServer) applyLocked(state State, mode applyMode) error {
	fullReset := mode == applyStartup || mode == applyRebuild
	var err error
	if s.engine != nil {
		err = s.engine.Apply(state, fullReset)
	}
	if err != nil {
		// Never leave revoked credentials usable or old firewall rules in place.
		if mode == applyRevoke || fullReset || !s.engine.Status().TunUp {
			err = errors.Join(err, s.engine.Close())
			if s.netHookFn != nil {
				err = errors.Join(err, s.netHookFn(false))
			}
		}
	} else if s.netHookFn != nil && (mode == applyRebuild || s.lastError != "") {
		// An incremental apply can recreate a tunnel after a previous failure.
		err = s.netHookFn(state.Enabled)
		if err != nil && state.Enabled {
			err = errors.Join(err, s.netHookFn(false))
		}
	}
	s.lastError = ""
	if err != nil {
		s.lastError = err.Error()
		log.Printf("wireguard: apply failed: %s", s.lastError)
		return fmt.Errorf("%w：%v", errApply, err)
	}
	return nil
}

func (s *appServer) buildStatus(st State) StatusResponse {
	var engSt EngineStatus
	if s.engine != nil {
		engSt = s.engine.Status()
	} else {
		engSt.Peers = map[string]PeerTelemetry{}
	}
	ni := s.netInfoFn(s.lanIP, st.IfaceName)
	tunnelSubnet := st.TunnelCIDR
	if p, err := netip.ParsePrefix(st.TunnelCIDR); err == nil {
		tunnelSubnet = p.Masked().String()
	}
	var online int
	var totalRx, totalTx uint64
	for _, peer := range st.Peers {
		if t, ok := engSt.Peers[peer.PublicKey]; ok {
			if t.Online && peer.Enabled {
				online++
			}
			totalRx += t.RxBytes
			totalTx += t.TxBytes
		}
	}
	s.applyMu.Lock()
	hookErr := s.lastError
	s.applyMu.Unlock()

	lastErr := engSt.LastError
	if hookErr != "" {
		lastErr = hookErr
	}
	return StatusResponse{
		Running:         true,
		TunUp:           engSt.TunUp,
		Enabled:         st.Enabled,
		Interface:       st.IfaceName,
		ListenPort:      st.ListenPort,
		TunnelCIDR:      st.TunnelCIDR,
		TunnelSubnet:    tunnelSubnet,
		EndpointHost:    st.EndpointHost,
		DetectedIPv4:    ni.DetectedIPv4,
		DetectedIPv6:    ni.DetectedIPv6,
		LANCIDR:         ni.LANCIDR,
		ServerPublicKey: st.ServerPublicKey,
		DNSServer:       st.DNSServer,
		MTU:             st.MTU,
		PeerCount:       len(st.Peers),
		OnlinePeers:     online,
		TotalRxBytes:    totalRx,
		TotalTxBytes:    totalTx,
		LastError:       lastErr,
	}
}

func projectPeer(peer Peer, telemetry map[string]PeerTelemetry) PeerView {
	pv := PeerView{
		ID:              peer.ID,
		Name:            peer.Name,
		Enabled:         peer.Enabled,
		Address:         peer.Address,
		PublicKey:       peer.PublicKey,
		HasPresharedKey: peer.PresharedKey != "",
		RouteMode:       peer.RouteMode,
		CreatedAt:       peer.CreatedAt,
	}
	if t, ok := telemetry[peer.PublicKey]; ok {
		pv.Endpoint = t.Endpoint
		pv.LastHandshakeUnix = t.LastHandshakeUnix
		pv.RxBytes = t.RxBytes
		pv.TxBytes = t.TxBytes
		pv.Online = t.Online && peer.Enabled
	}
	return pv
}

func (s *appServer) handleStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.buildStatus(s.store.Snapshot()))
}

func (s *appServer) reportSummary(st State) {
	if s.summary == nil {
		return
	}
	var engSt EngineStatus
	if s.engine != nil {
		engSt = s.engine.Status()
	}
	online := 0
	for _, peer := range st.Peers {
		if t, ok := engSt.Peers[peer.PublicKey]; ok && t.Online && peer.Enabled {
			online++
		}
	}
	s.summary.Report(buildWireGuardSummary(st.Enabled, engSt.TunUp, st.IfaceName, st.ListenPort, online, len(st.Peers)))
}

func (s *appServer) reportSummaryAsync(st State) {
	if s.summary == nil {
		return
	}
	go s.reportSummary(st)
}

func (s *appServer) handleUpdateServer(w http.ResponseWriter, r *http.Request) {
	var req ServerUpdateRequest
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.applyMu.Lock()
	st, fullReset, err := s.store.UpdateServer(req)
	if err == nil && (fullReset || s.lastError != "") {
		err = s.applyLocked(st, applyRebuild)
	}
	s.applyMu.Unlock()
	if err != nil {
		writeError(w, statusForStoreErr(err), err.Error())
		return
	}
	s.reportSummaryAsync(st)
	writeJSON(w, http.StatusOK, s.buildStatus(st))
}

func (s *appServer) handleRotateKey(w http.ResponseWriter, _ *http.Request) {
	s.applyMu.Lock()
	st, err := s.store.RotateServerKey()
	if err == nil {
		err = s.applyLocked(st, applyRevoke)
	}
	s.applyMu.Unlock()
	if err != nil {
		writeError(w, statusForStoreErr(err), err.Error())
		return
	}
	s.reportSummaryAsync(st)
	writeJSON(w, http.StatusOK, s.buildStatus(st))
}

func (s *appServer) handleListPeers(w http.ResponseWriter, _ *http.Request) {
	st := s.store.Snapshot()
	var telemetry map[string]PeerTelemetry
	if s.engine != nil {
		telemetry = s.engine.Status().Peers
	}
	views := make([]PeerView, 0, len(st.Peers))
	for _, peer := range st.Peers {
		views = append(views, projectPeer(peer, telemetry))
	}
	writeJSON(w, http.StatusOK, map[string]any{"peers": views})
}

func (s *appServer) handleCreatePeer(w http.ResponseWriter, r *http.Request) {
	var req PeerCreateRequest
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.applyMu.Lock()
	peer, st, err := s.store.CreatePeer(req)
	if err == nil {
		err = s.applyLocked(st, applyIncremental)
	}
	s.applyMu.Unlock()
	if err != nil {
		writeError(w, statusForStoreErr(err), err.Error())
		return
	}
	s.reportSummaryAsync(st)
	var telemetry map[string]PeerTelemetry
	if s.engine != nil {
		telemetry = s.engine.Status().Peers
	}
	writeJSON(w, http.StatusCreated, projectPeer(peer, telemetry))
}

func (s *appServer) handleUpdatePeer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req PeerUpdateRequest
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.applyMu.Lock()
	peer, st, err := s.store.UpdatePeer(id, req)
	if err == nil {
		mode := applyIncremental
		if !peer.Enabled {
			mode = applyRevoke
		}
		err = s.applyLocked(st, mode)
	}
	s.applyMu.Unlock()
	if err != nil {
		writeError(w, statusForStoreErr(err), err.Error())
		return
	}
	s.reportSummaryAsync(st)
	var telemetry map[string]PeerTelemetry
	if s.engine != nil {
		telemetry = s.engine.Status().Peers
	}
	writeJSON(w, http.StatusOK, projectPeer(peer, telemetry))
}

func (s *appServer) handleDeletePeer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.applyMu.Lock()
	st, err := s.store.DeletePeer(id)
	if err == nil {
		err = s.applyLocked(st, applyRevoke)
	}
	s.applyMu.Unlock()
	if err != nil {
		writeError(w, statusForStoreErr(err), err.Error())
		return
	}
	s.reportSummaryAsync(st)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *appServer) handlePeerConfig(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	peer, st, ok := s.store.PeerByID(id)
	if !ok {
		writeError(w, http.StatusNotFound, "未找到该设备")
		return
	}
	ni := s.netInfoFn(s.lanIP, st.IfaceName)
	filename, conf, endpointMissing, err := buildClientConf(st, peer, ni.LANCIDR)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	qrURI, err := renderQRDataURI(conf)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, PeerConfigResponse{
		ID:              peer.ID,
		Name:            peer.Name,
		Filename:        filename,
		Conf:            conf,
		QRDataURI:       qrURI,
		EndpointMissing: endpointMissing,
	})
}

func readJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("请求 JSON 无效: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("请求体包含多余内容")
	}
	return nil
}

func statusForStoreErr(err error) int {
	switch {
	case errors.Is(err, errApply):
		return http.StatusInternalServerError
	case errors.Is(err, os.ErrNotExist):
		return http.StatusNotFound
	case errors.Is(err, errFlashSpaceLow):
		return http.StatusInsufficientStorage
	default:
		return http.StatusBadRequest
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
