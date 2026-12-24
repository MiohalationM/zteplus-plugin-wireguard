//go:build !linux

package applet

import "sync"

type stubEngine struct {
	mu        sync.Mutex
	lastError string
}

func newWGEngine() WGEngine {
	return &stubEngine{
		lastError: "当前系统非 Linux，已以离线配置模式运行（仍可管理设备与导出二维码）",
	}
}

func (e *stubEngine) Apply(state State, _ bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !state.Enabled {
		e.lastError = ""
		return nil
	}
	e.lastError = "当前系统非 Linux，已以离线配置模式运行（仍可管理设备与导出二维码）"
	return nil
}

func (e *stubEngine) Status() EngineStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	return EngineStatus{
		TunUp:     false,
		LastError: e.lastError,
		Peers:     map[string]PeerTelemetry{},
	}
}

func (e *stubEngine) Close() error {
	return nil
}
