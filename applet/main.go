// Command wg-panel provides the embedded userspace WireGuard server and native QR console
// for the official ZTEPlus v2 wireguard .rpkg plugin.
package applet

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func defaultAdminPort() string {
	v := strings.TrimSpace(os.Getenv("RPKG_ADMIN_PORT"))
	if p, err := strconv.Atoi(v); err == nil && p >= 1 && p <= 65535 {
		return strconv.Itoa(p)
	}
	return "9114"
}

func defaultListenAddr() string {
	return "127.0.0.1:" + defaultAdminPort()
}

//go:embed web/*
var embeddedWeb embed.FS

func runStatusCLI(listen string) error {
	client := &http.Client{
		Timeout:   8 * time.Second,
		Transport: &http.Transport{Proxy: nil},
	}
	resp, err := client.Get("http://" + listen + "/api/status")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var st StatusResponse
	if err := json.Unmarshal(body, &st); err != nil {
		fmt.Println(strings.TrimSpace(string(body)))
		return nil
	}
	stateText := "已暂停"
	if st.Enabled {
		if st.TunUp {
			stateText = "运行中"
		} else {
			stateText = "已启用（隧道未就绪）"
		}
	}
	addr := st.EndpointHost
	if addr == "" {
		if st.DetectedIPv6 != "" {
			addr = st.DetectedIPv6
		} else if st.DetectedIPv4 != "" {
			addr = st.DetectedIPv4
		} else {
			addr = "未设置公网地址"
		}
	}
	msg := fmt.Sprintf("WireGuard %s | 接口 %s | UDP %d | 在线设备 %d/%d | 地址 %s",
		stateText, st.Interface, st.ListenPort, st.OnlinePeers, st.PeerCount, addr)
	if st.LastError != "" {
		msg += " | 提示: " + st.LastError
	}
	fmt.Println(msg)
	return nil
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

// Main runs the wg-panel applet using a local FlagSet so it composes cleanly in zteplus-box.
func Main() {
	flags := flag.NewFlagSet("wg-panel", flag.ContinueOnError)
	listen := flags.String("listen", defaultListenAddr(), "HTTP listen address")
	dataDir := flags.String("data-dir", envOrDefault("RPKG_DATA_DIR", "."), "persistent data directory for state.json")
	runtimeDir := flags.String("runtime-dir", envOrDefault("RPKG_RUNTIME_DIR", "/tmp/zteplus-wireguard"), "tmpfs runtime directory for wg.env")
	lanIP := flags.String("lan-ip", envOrDefault("RPKG_LAN_IP", "192.168.5.1"), "router LAN IP address")
	statusOnly := flags.Bool("status", false, "query running daemon status and exit")
	if err := flags.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		os.Exit(2)
	}

	if *statusOnly {
		if err := runStatusCLI(*listen); err != nil {
			fmt.Fprintf(os.Stderr, "wireguard: 获取状态失败: %v\n", err)
			os.Exit(1)
		}
		return
	}

	log.SetFlags(log.LstdFlags)

	store, err := newStore(*dataDir, *runtimeDir, *lanIP, defaultFreeSpace)
	if err != nil {
		log.Fatalf("wireguard: init store failed: %v", err)
	}
	webSub, err := fs.Sub(embeddedWeb, "web")
	if err != nil {
		log.Fatalf("wireguard: embedded web failed: %v", err)
	}

	engine := newWGEngine()
	app := newAppServer(store, engine, webSub, *lanIP, defaultNetHook(*runtimeDir))
	// Bring up the WireGuard TUN immediately on boot without re-invoking net_up.sh here;
	// ZTEPlus host executes scripts/net_up.sh right after process launch.
	bootState := store.Snapshot()
	_ = app.applyLocked(bootState, applyStartup)
	app.reportSummaryAsync(bootState)

	srv := &http.Server{
		Addr:              *listen,
		Handler:           app,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	if app.summary != nil {
		go func() {
			tick := time.NewTicker(30 * time.Second)
			defer tick.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
					app.reportSummary(store.Snapshot())
				}
			}
		}()
	}

	go func() {
		log.Printf("wireguard: listening on http://%s (data=%s runtime=%s)", *listen, *dataDir, *runtimeDir)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("wireguard: http server failed: %v", err)
		}
	}()

	<-ctx.Done()
	log.Printf("wireguard: shutting down cleanly...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	_ = engine.Close()
}
