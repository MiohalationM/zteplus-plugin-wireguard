package applet

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type summaryPayload struct {
	Text    string            `json:"text"`
	Metrics map[string]string `json:"metrics,omitempty"`
}

type summaryReporter struct {
	url    string
	token  string
	client *http.Client
	mu     sync.Mutex
	last   string
}

func newSummaryReporterFromEnv() *summaryReporter {
	base := strings.TrimRight(strings.TrimSpace(os.Getenv("RPKG_HOST_API")), "/")
	tok := strings.TrimSpace(os.Getenv("RPKG_HOST_TOKEN"))
	if base == "" || tok == "" {
		return nil
	}
	return newSummaryReporter(base+"/v1/summary", tok)
}

func newSummaryReporter(url, token string) *summaryReporter {
	url = strings.TrimSpace(url)
	token = strings.TrimSpace(token)
	if url == "" || token == "" {
		return nil
	}
	return &summaryReporter{
		url:   url,
		token: token,
		client: &http.Client{
			Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
			Timeout:       4 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

func isLoopbackHTTP(req *http.Request) bool {
	if req == nil || req.URL == nil || req.URL.Scheme != "http" {
		return false
	}
	h := req.URL.Hostname()
	return h == "127.0.0.1" || h == "::1" || h == "localhost"
}

func (r *summaryReporter) Report(p summaryPayload) {
	if r == nil {
		return
	}
	body, err := json.Marshal(p)
	if err != nil {
		return
	}
	key := string(body)
	r.mu.Lock()
	if key == r.last {
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()
	req, err := http.NewRequest(http.MethodPost, r.url, bytes.NewReader(body))
	if err != nil || !isLoopbackHTTP(req) {
		return
	}
	req.Header.Set("Authorization", "Bearer "+r.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		r.mu.Lock()
		r.last = key
		r.mu.Unlock()
	}
}

func buildWireGuardSummary(enabled, tunUp bool, iface string, listenPort, onlinePeers, totalPeers int) summaryPayload {
	stateCode, stateLabel := "paused", "已暂停"
	if enabled {
		if tunUp {
			stateCode, stateLabel = "up", "运行中"
		} else {
			stateCode, stateLabel = "enabled_down", "未就绪"
		}
	}
	text := fmt.Sprintf("WireGuard %s（%s · UDP %d · 在线 %d/%d）", stateLabel, iface, listenPort, onlinePeers, totalPeers)
	return summaryPayload{
		Text: text,
		Metrics: map[string]string{
			"state":        stateCode,
			"iface":        iface,
			"port":         strconv.Itoa(listenPort),
			"peers_online": strconv.Itoa(onlinePeers),
			"peers_total":  strconv.Itoa(totalPeers),
		},
	}
}
