//go:build linux

package applet

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

type linuxEngine struct {
	mu          sync.Mutex
	dev         *device.Device
	iface       string
	lastError   string
	appliedHex  map[string]bool
	runningPort int
	runningCIDR string
	runningMTU  int
}

func newWGEngine() WGEngine {
	return &linuxEngine{}
}

func (e *linuxEngine) Apply(state State, fullReset bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if !state.Enabled {
		e.closeLocked()
		e.lastError = ""
		return nil
	}

	needCreate := e.dev == nil ||
		fullReset ||
		e.iface != state.IfaceName ||
		e.runningPort != state.ListenPort ||
		e.runningCIDR != state.TunnelCIDR ||
		e.runningMTU != state.MTU

	if needCreate {
		e.closeLocked()
		if err := e.createLocked(state); err != nil {
			e.lastError = err.Error()
			return err
		}
		e.lastError = ""
		return nil
	}

	uapi, err := buildIncrementalUAPI(state, false, e.appliedHex)
	if err != nil {
		e.lastError = err.Error()
		return err
	}
	if err := e.dev.IpcSet(uapi); err != nil {
		e.lastError = fmt.Sprintf("热更新 WireGuard 配置失败: %v", err)
		return err
	}
	e.appliedHex = activePeerHexSet(state)
	e.lastError = ""
	return nil
}

func (e *linuxEngine) createLocked(state State) error {
	uapi, err := buildUAPI(state, true)
	if err != nil {
		return err
	}
	tunDev, err := tun.CreateTUN(state.IfaceName, state.MTU)
	if err != nil {
		return fmt.Errorf("创建 TUN 网卡 %s 失败（需要 root/CAP_NET_ADMIN 与 /dev/net/tun）: %w", state.IfaceName, err)
	}
	logger := &device.Logger{
		Verbosef: func(string, ...any) {},
		Errorf: func(format string, args ...any) {
			log.Printf("wireguard-go: "+format, args...)
		},
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), logger)
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return fmt.Errorf("写入 WireGuard UAPI 配置失败: %w", err)
	}
	if err := configureLinuxInterface(state.IfaceName, state.TunnelCIDR, state.MTU); err != nil {
		dev.Close()
		return fmt.Errorf("配置网卡 %s 地址/MTU 失败: %w", state.IfaceName, err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return fmt.Errorf("启动 WireGuard 接口 %s 失败: %w", state.IfaceName, err)
	}
	e.dev = dev
	e.iface = state.IfaceName
	e.runningPort = state.ListenPort
	e.runningCIDR = state.TunnelCIDR
	e.runningMTU = state.MTU
	e.appliedHex = activePeerHexSet(state)
	return nil
}

func (e *linuxEngine) closeLocked() {
	if e.dev != nil {
		e.dev.Close()
		e.dev = nil
	}
	e.appliedHex = nil
	e.runningPort = 0
	e.runningCIDR = ""
	e.runningMTU = 0
}

func (e *linuxEngine) Status() EngineStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := EngineStatus{
		TunUp:     e.dev != nil,
		LastError: e.lastError,
		Peers:     map[string]PeerTelemetry{},
	}
	if e.dev == nil {
		return st
	}
	raw, err := e.dev.IpcGet()
	if err != nil {
		st.LastError = fmt.Sprintf("读取 WireGuard 状态失败: %v", err)
		return st
	}
	st.Peers = parseUAPI(raw, time.Now().Unix())
	return st
}

func (e *linuxEngine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.closeLocked()
	return nil
}

func configureLinuxInterface(iface, cidr string, mtu int) error {
	mtuStr := strconv.Itoa(mtu)
	if ipBin, err := exec.LookPath("ip"); err == nil {
		if out, err := exec.Command(ipBin, "addr", "replace", cidr, "dev", iface).CombinedOutput(); err == nil {
			if out2, err2 := exec.Command(ipBin, "link", "set", "dev", iface, "mtu", mtuStr, "up").CombinedOutput(); err2 == nil {
				return nil
			} else {
				log.Printf("wireguard: ip link failed (%v: %s), trying ifconfig fallback", err2, string(out2))
			}
		} else {
			log.Printf("wireguard: ip addr replace failed (%v: %s), trying ifconfig fallback", err, string(out))
		}
	}

	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return err
	}
	mask := net.CIDRMask(p.Bits(), 32)
	maskStr := net.IP(mask).String()
	ifconfigBin, err := exec.LookPath("ifconfig")
	if err != nil {
		return fmt.Errorf("未找到 ip 或 ifconfig 命令")
	}
	if out, err := exec.Command(ifconfigBin, iface, p.Addr().String(), "netmask", maskStr, "mtu", mtuStr, "up").CombinedOutput(); err != nil {
		return fmt.Errorf("ifconfig 失败: %w (%s)", err, string(out))
	}
	return nil
}
