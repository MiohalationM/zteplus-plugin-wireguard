package applet

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

const stateFilename = "state.json"
const wgEnvFilename = "wg.env"

var errFlashSpaceLow = errors.New("可用存储空间不足（需保留至少 2.5 MiB + 64 KiB），已拒绝写入")

type freeSpaceFunc func(dir string) (uint64, error)

func defaultFreeSpace(dir string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	if st.Bsize <= 0 {
		return 0, errors.New("invalid filesystem block size")
	}
	return st.Bavail * uint64(st.Bsize), nil
}

// Store persists WireGuard state to ${dataDir}/state.json and live hook env to ${runtimeDir}/wg.env.
type Store struct {
	mu          sync.RWMutex
	dataDir     string
	runtimeDir  string
	lanIP       string
	freeSpaceFn freeSpaceFunc
	nowFn       func() time.Time
	state       State
}

func newStore(dataDir, runtimeDir, lanIP string, freeSpaceFn freeSpaceFunc) (*Store, error) {
	if freeSpaceFn == nil {
		freeSpaceFn = defaultFreeSpace
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
		return nil, fmt.Errorf("create runtime dir: %w", err)
	}
	s := &Store{
		dataDir:     dataDir,
		runtimeDir:  runtimeDir,
		lanIP:       lanIP,
		freeSpaceFn: freeSpaceFn,
		nowFn:       time.Now,
	}
	if err := s.loadOrInit(); err != nil {
		return nil, err
	}
	if err := s.writeRuntimeEnvLocked(s.state); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) loadOrInit() error {
	path := filepath.Join(s.dataDir, stateFilename)
	raw, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read %s: %w", stateFilename, err)
		}
		priv, pub, kerr := generateKeyPair()
		if kerr != nil {
			return kerr
		}
		dns := ""
		if ip, perr := netip.ParseAddr(s.lanIP); perr == nil {
			dns = ip.String()
		}
		s.state = State{
			Enabled:          true,
			IfaceName:        defaultIfaceName,
			ListenPort:       defaultListenPort,
			TunnelCIDR:       defaultTunnelCIDR,
			DNSServer:        dns,
			MTU:              defaultMTU,
			ServerPrivateKey: priv,
			ServerPublicKey:  pub,
			Peers:            []Peer{},
		}
		return s.saveLocked(s.state)
	}

	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("parse %s: %w", stateFilename, err)
	}
	if err := s.normalizeLoaded(&st); err != nil {
		return err
	}
	s.state = st
	return nil
}

func (s *Store) normalizeLoaded(st *State) error {
	if st.IfaceName == "" {
		st.IfaceName = defaultIfaceName
	}
	iface, err := validateIfaceName(st.IfaceName)
	if err != nil {
		return err
	}
	st.IfaceName = iface
	if st.ListenPort == 0 {
		st.ListenPort = defaultListenPort
	}
	if err := validateListenPort(st.ListenPort); err != nil {
		return err
	}
	if st.TunnelCIDR == "" {
		st.TunnelCIDR = defaultTunnelCIDR
	}
	cidr, _, err := validateTunnelCIDR(st.TunnelCIDR)
	if err != nil {
		return err
	}
	st.TunnelCIDR = cidr
	if st.MTU == 0 {
		st.MTU = defaultMTU
	}
	if err := validateMTU(st.MTU); err != nil {
		return err
	}
	host, err := validateEndpointHost(st.EndpointHost)
	if err != nil {
		return err
	}
	st.EndpointHost = host
	dns, err := validateDNSServer(st.DNSServer)
	if err != nil {
		return err
	}
	st.DNSServer = dns
	if st.ServerPrivateKey == "" {
		priv, pub, kerr := generateKeyPair()
		if kerr != nil {
			return kerr
		}
		st.ServerPrivateKey = priv
		st.ServerPublicKey = pub
	} else {
		pub, kerr := derivePublicKey(st.ServerPrivateKey)
		if kerr != nil {
			return kerr
		}
		st.ServerPublicKey = pub
	}
	if st.Peers == nil {
		st.Peers = []Peer{}
	}
	for i := range st.Peers {
		mode, merr := validateRouteMode(st.Peers[i].RouteMode)
		if merr != nil {
			st.Peers[i].RouteMode = routeModeLAN
		} else {
			st.Peers[i].RouteMode = mode
		}
		if st.Peers[i].PrivateKey != "" {
			if pub, derr := derivePublicKey(st.Peers[i].PrivateKey); derr == nil {
				st.Peers[i].PublicKey = pub
			}
		}
	}
	return nil
}

func (s *Store) checkFreeSpace(dir string, size int) error {
	avail, err := s.freeSpaceFn(dir)
	if err != nil {
		return fmt.Errorf("检查可用空间失败: %w", err)
	}
	minNeed := flashFloorBytes + max(flashMarginBytes, uint64(size)+16*1024)
	if avail < minNeed {
		return fmt.Errorf("%w（当前剩余 %d B，最低需 %d B）", errFlashSpaceLow, avail, minNeed)
	}
	return nil
}

func (s *Store) writeAtomic(dir, filename string, data []byte, mode os.FileMode) error {
	if err := s.checkFreeSpace(dir, len(data)); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, filename+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	dst := filepath.Join(dir, filename)
	if err := os.Rename(tmpPath, dst); err != nil {
		return fmt.Errorf("rename %s: %w", dst, err)
	}
	cleanup = false
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func (s *Store) saveLocked(st State) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return s.writeAtomic(s.dataDir, stateFilename, data, 0o600)
}

func (s *Store) writeRuntimeEnvLocked(st State) error {
	return s.writeAtomic(s.runtimeDir, wgEnvFilename, []byte(formatWGEnv(st)), 0o600)
}

func cloneState(st State) State {
	cp := st
	if st.Peers != nil {
		cp.Peers = make([]Peer, len(st.Peers))
		copy(cp.Peers, st.Peers)
	}
	return cp
}

// Snapshot returns a deep copy of the current state.
func (s *Store) Snapshot() State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneState(s.state)
}

// UpdateServer validates and applies server settings, returning the new state and whether
// the TUN interface / network hooks require a full reset.
func (s *Store) UpdateServer(req ServerUpdateRequest) (State, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	next := cloneState(s.state)
	if req.Enabled != nil {
		next.Enabled = *req.Enabled
	}
	if req.ListenPort != nil {
		if err := validateListenPort(*req.ListenPort); err != nil {
			return State{}, false, err
		}
		next.ListenPort = *req.ListenPort
	}
	if req.TunnelCIDR != nil {
		cidr, prefix, err := validateTunnelCIDR(*req.TunnelCIDR)
		if err != nil {
			return State{}, false, err
		}
		for _, peer := range next.Peers {
			if _, perr := normalizePeerAddress(peer.Address, prefix); perr != nil {
				return State{}, false, fmt.Errorf("现有设备「%s」(%s) 与新隧道网段不兼容：%w", peer.Name, peer.Address, perr)
			}
		}
		next.TunnelCIDR = cidr
	}
	if req.EndpointHost != nil {
		host, err := validateEndpointHost(*req.EndpointHost)
		if err != nil {
			return State{}, false, err
		}
		next.EndpointHost = host
	}
	if req.DNSServer != nil {
		dns, err := validateDNSServer(*req.DNSServer)
		if err != nil {
			return State{}, false, err
		}
		next.DNSServer = dns
	}
	if req.MTU != nil {
		if err := validateMTU(*req.MTU); err != nil {
			return State{}, false, err
		}
		next.MTU = *req.MTU
	}

	fullReset := next.Enabled != s.state.Enabled ||
		next.ListenPort != s.state.ListenPort ||
		next.TunnelCIDR != s.state.TunnelCIDR ||
		next.MTU != s.state.MTU ||
		next.IfaceName != s.state.IfaceName

	if err := s.saveLocked(next); err != nil {
		return State{}, false, err
	}
	if err := s.writeRuntimeEnvLocked(next); err != nil {
		return State{}, false, err
	}
	s.state = next
	return cloneState(next), fullReset, nil
}

// RotateServerKey replaces the server Curve25519 keypair.
func (s *Store) RotateServerKey() (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	priv, pub, err := generateKeyPair()
	if err != nil {
		return State{}, err
	}
	next := cloneState(s.state)
	next.ServerPrivateKey = priv
	next.ServerPublicKey = pub
	if err := s.saveLocked(next); err != nil {
		return State{}, err
	}
	s.state = next
	return cloneState(next), nil
}

// CreatePeer allocates a unique tunnel IP and keypair for a new client device.
func (s *Store) CreatePeer(req PeerCreateRequest) (Peer, State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	name, err := validatePeerName(req.Name)
	if err != nil {
		return Peer{}, State{}, err
	}
	mode, err := validateRouteMode(req.RouteMode)
	if err != nil {
		return Peer{}, State{}, err
	}
	prefix, err := netip.ParsePrefix(s.state.TunnelCIDR)
	if err != nil {
		return Peer{}, State{}, err
	}
	var addr string
	if req.Address == "" {
		addr, err = allocatePeerAddress(prefix, s.state.Peers, "")
		if err != nil {
			return Peer{}, State{}, err
		}
	} else {
		addr, err = normalizePeerAddress(req.Address, prefix)
		if err != nil {
			return Peer{}, State{}, err
		}
		for _, p := range s.state.Peers {
			if p.Address == addr {
				return Peer{}, State{}, fmt.Errorf("隧道 IP %s 已被设备「%s」占用", addr, p.Name)
			}
		}
	}
	id, err := generatePeerID()
	if err != nil {
		return Peer{}, State{}, err
	}
	priv, pub, err := generateKeyPair()
	if err != nil {
		return Peer{}, State{}, err
	}
	usePSK := true
	if req.UsePSK != nil {
		usePSK = *req.UsePSK
	}
	psk := ""
	if usePSK {
		psk, err = generatePresharedKey()
		if err != nil {
			return Peer{}, State{}, err
		}
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	peer := Peer{
		ID:           id,
		Name:         name,
		Enabled:      enabled,
		Address:      addr,
		PrivateKey:   priv,
		PublicKey:    pub,
		PresharedKey: psk,
		RouteMode:    mode,
		CreatedAt:    s.nowFn().Unix(),
	}

	next := cloneState(s.state)
	next.Peers = append(next.Peers, peer)
	if err := s.saveLocked(next); err != nil {
		return Peer{}, State{}, err
	}
	s.state = next
	return peer, cloneState(next), nil
}

// UpdatePeer updates a peer's name, address, route mode, or enabled flag.
func (s *Store) UpdatePeer(id string, req PeerUpdateRequest) (Peer, State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	idx := -1
	for i := range s.state.Peers {
		if s.state.Peers[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return Peer{}, State{}, os.ErrNotExist
	}
	next := cloneState(s.state)
	peer := next.Peers[idx]
	if req.Name != nil {
		name, err := validatePeerName(*req.Name)
		if err != nil {
			return Peer{}, State{}, err
		}
		peer.Name = name
	}
	if req.RouteMode != nil {
		mode, err := validateRouteMode(*req.RouteMode)
		if err != nil {
			return Peer{}, State{}, err
		}
		peer.RouteMode = mode
	}
	if req.Enabled != nil {
		peer.Enabled = *req.Enabled
	}
	if req.Address != nil {
		prefix, err := netip.ParsePrefix(next.TunnelCIDR)
		if err != nil {
			return Peer{}, State{}, err
		}
		addr, err := normalizePeerAddress(*req.Address, prefix)
		if err != nil {
			return Peer{}, State{}, err
		}
		for i, other := range next.Peers {
			if i != idx && other.Address == addr {
				return Peer{}, State{}, fmt.Errorf("隧道 IP %s 已被设备「%s」占用", addr, other.Name)
			}
		}
		peer.Address = addr
	}
	next.Peers[idx] = peer
	if err := s.saveLocked(next); err != nil {
		return Peer{}, State{}, err
	}
	s.state = next
	return peer, cloneState(next), nil
}

// DeletePeer removes a peer by ID.
func (s *Store) DeletePeer(id string) (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	idx := -1
	for i := range s.state.Peers {
		if s.state.Peers[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return State{}, os.ErrNotExist
	}
	next := cloneState(s.state)
	next.Peers = append(next.Peers[:idx], next.Peers[idx+1:]...)
	if err := s.saveLocked(next); err != nil {
		return State{}, err
	}
	s.state = next
	return cloneState(next), nil
}

// PeerByID fetches a copy of one peer and the current state snapshot.
func (s *Store) PeerByID(id string) (Peer, State, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, peer := range s.state.Peers {
		if peer.ID == id {
			return peer, cloneState(s.state), true
		}
	}
	return Peer{}, State{}, false
}
