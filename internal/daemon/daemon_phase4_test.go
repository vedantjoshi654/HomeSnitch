package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/homesnitch/homesnitch/internal/model"
)

type apiClient struct {
	t      *testing.T
	base   string
	client *http.Client
	jar    *cookiejar.Jar
	csrf   string
}

func newAPIClient(t *testing.T, base string) *apiClient {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	return &apiClient{t: t, base: base, client: &http.Client{Jar: jar, Timeout: 10 * time.Second}, jar: jar}
}

func (c *apiClient) do(method, path string, body any, mutate func(*http.Request)) (int, []byte, http.Header) {
	c.t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			c.t.Fatal(err)
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, c.base+path, rdr)
	if err != nil {
		c.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if mutate != nil {
		mutate(req)
	}
	if c.csrf != "" && req.Header.Get("X-CSRF-Token") == "" {
		switch method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			req.Header.Set("X-CSRF-Token", c.csrf)
		}
	}
	resp, err := c.client.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw, resp.Header
}

func (c *apiClient) cookieHeader() string {
	c.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, c.base, nil)
	var parts []string
	for _, ck := range c.jar.Cookies(req.URL) {
		parts = append(parts, ck.Name+"="+ck.Value)
	}
	return strings.Join(parts, "; ")
}

func decode[T any](t *testing.T, raw []byte) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode %T: %v (%s)", out, err, raw)
	}
	return out
}

// TestDaemonHTTPAPIDrivesDNS verifies the HTTP API is served by the real
// daemon and that API mutations (policy flags, domain overrides) immediately
// change real DNS answers through the daemon's OnConfigChanged wiring.
func TestDaemonHTTPAPIDrivesDNS(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	up := startTestUpstream(t)
	d := newTestDaemon(t, dir, up.addr)
	startDaemon(t, d)

	waitFor(t, "http listener", func() bool {
		a := d.HTTPAddr()
		return a != "" && a != "127.0.0.1:0"
	})
	httpAddr := d.HTTPAddr()
	base := "http://" + httpAddr
	api := newAPIClient(t, base)

	// Seed a device at the loopback DNS client address.
	dev, _, err := d.Store().UpsertDiscovered(ctx, model.DiscoveryObservation{
		MAC: "aa:bb:cc:dd:ee:40", IP: "127.0.0.1", Hostname: "api-tv", PolicyClass: model.ClassD, LastSeen: time.Now().Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// ---- public pre-setup surface ----
	status, raw, _ := api.do(http.MethodGet, "/api/health", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("health = %d %s", status, raw)
	}
	health := decode[map[string]any](t, raw)
	if health["ok"] != true || health["setup_required"] != true || health["version"] != "test" {
		t.Fatalf("health = %s", raw)
	}
	status, raw, _ = api.do(http.MethodGet, "/api/devices", nil, nil)
	if status != http.StatusPreconditionRequired || !strings.Contains(string(raw), `"setup_required"`) {
		t.Fatalf("devices before setup = %d %s", status, raw)
	}
	status, raw, _ = api.do(http.MethodGet, "/", nil, nil)
	if status != http.StatusOK || !strings.Contains(string(raw), "HomeSnitch") {
		t.Fatalf("SPA index = %d", status)
	}

	// ---- setup ----
	status, raw, _ = api.do(http.MethodPost, "/api/setup", map[string]string{"password": "daemon-api-password"}, nil)
	if status != http.StatusCreated {
		t.Fatalf("setup = %d %s", status, raw)
	}
	sess := decode[struct {
		CSRFToken string `json:"csrf_token"`
	}](t, raw)
	api.csrf = sess.CSRFToken

	// ---- device list/detail through the real store ----
	status, raw, _ = api.do(http.MethodGet, "/api/devices", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("devices = %d %s", status, raw)
	}
	list := decode[struct {
		Devices []model.DeviceSummary `json:"devices"`
	}](t, raw)
	if len(list.Devices) != 1 || list.Devices[0].ID != dev.ID || list.Devices[0].Name() != "api-tv" {
		t.Fatalf("device list = %+v", list.Devices)
	}

	// ---- real DNS baseline: telemetry is listed, so DNS sinkholes it ----
	dnsAddr := d.DNSAddr()
	if got := queryA(t, dnsAddr, "www.google-analytics.com"); got != "0.0.0.0" {
		t.Fatalf("default telemetry answer = %q, want sinkhole 0.0.0.0", got)
	}

	// ---- API device override allow -> resolves upstream despite the list ----
	status, raw, _ = api.do(http.MethodPost, "/api/devices/"+dev.ID+"/overrides", map[string]string{"domain": "www.google-analytics.com", "action": "allow"}, nil)
	if status != http.StatusOK {
		t.Fatalf("add override = %d %s", status, raw)
	}
	if got := queryA(t, dnsAddr, "www.google-analytics.com"); got != "203.0.113.77" {
		t.Fatalf("telemetry answer after API allow override = %q, want upstream 203.0.113.77", got)
	}
	// Delete override -> blocked again.
	status, raw, _ = api.do(http.MethodDelete, "/api/devices/"+dev.ID+"/overrides/www.google-analytics.com", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("delete override = %d %s", status, raw)
	}
	if got := queryA(t, dnsAddr, "www.google-analytics.com"); got != "0.0.0.0" {
		t.Fatalf("telemetry answer after override delete = %q, want 0.0.0.0", got)
	}

	// ---- API PATCH is_quarantined -> clean domain sinkholed, then restored ----
	if got := queryA(t, dnsAddr, "example.com"); got != "203.0.113.77" {
		t.Fatalf("clean domain before quarantine = %q, want upstream", got)
	}
	status, raw, _ = api.do(http.MethodPatch, "/api/devices/"+dev.ID+"/policy", map[string]any{"is_quarantined": true}, nil)
	if status != http.StatusOK {
		t.Fatalf("patch quarantine = %d %s", status, raw)
	}
	if got := queryA(t, dnsAddr, "example.com"); got != "0.0.0.0" {
		t.Fatalf("clean domain after API quarantine = %q, want sinkhole 0.0.0.0", got)
	}
	status, raw, _ = api.do(http.MethodPatch, "/api/devices/"+dev.ID+"/policy", map[string]any{"is_quarantined": false}, nil)
	if status != http.StatusOK {
		t.Fatalf("patch unquarantine = %d %s", status, raw)
	}
	if got := queryA(t, dnsAddr, "example.com"); got != "203.0.113.77" {
		t.Fatalf("clean domain after API unquarantine = %q, want upstream", got)
	}

	// ---- overview/settings reflect the live daemon state ----
	// DNS log rows are flushed asynchronously in batches by the resolver, so
	// poll briefly until the four answered lookups above are persisted.
	var ov model.Overview
	// Six lookups above: blocked, allowed (override), blocked (override
	// removed), allowed, blocked (quarantine), allowed (unquarantined).
	waitFor(t, "overview counters to include the DNS queries", func() bool {
		status, raw, _ := api.do(http.MethodGet, "/api/overview", nil, nil)
		if status != http.StatusOK {
			return false
		}
		ov = decode[model.Overview](t, raw)
		return ov.TotalQueries24h == 6 && ov.BlockedQueries24h == 3
	})
	if ov.TotalDevices != 1 || ov.ActiveDevices != 1 || ov.BypassedQueries24h != 0 {
		t.Errorf("overview counters = total devices %d active %d bypassed %d", ov.TotalDevices, ov.ActiveDevices, ov.BypassedQueries24h)
	}
	if ov.DNSAddr != dnsAddr {
		t.Errorf("overview dns_addr = %q, want %q", ov.DNSAddr, dnsAddr)
	}
	if ov.EBPFActive || ov.EBPFAttached {
		t.Errorf("overview ebpf should be inactive with --no-ebpf: active=%v attached=%v", ov.EBPFActive, ov.EBPFAttached)
	}
	if ov.Interface == "" || ov.GeneratedAt == 0 {
		t.Errorf("overview interface/generated = %q / %d", ov.Interface, ov.GeneratedAt)
	}
	status, raw, _ = api.do(http.MethodGet, "/api/settings", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("settings = %d %s", status, raw)
	}
	st := decode[struct {
		Version      string `json:"version"`
		HTTPAddr     string `json:"http_addr"`
		DNSAddr      string `json:"dns_addr"`
		DNSListening bool   `json:"dns_listening"`
		EBPFActive   bool   `json:"ebpf_active"`
		Telegram     struct {
			Configured bool `json:"configured"`
		} `json:"telegram"`
		Lists struct {
			FetchEnabled bool `json:"fetch_enabled"`
			Rules        int  `json:"rules"`
		} `json:"lists"`
	}](t, raw)
	if st.Version != "test" || st.HTTPAddr != httpAddr || st.DNSAddr != dnsAddr || !st.DNSListening || st.EBPFActive {
		t.Errorf("settings = %+v", st)
	}
	if st.Telegram.Configured || st.Lists.FetchEnabled || st.Lists.Rules < 20 {
		t.Errorf("settings telegram/lists = %+v / %+v", st.Telegram, st.Lists)
	}

	// ---- DoH lookup raises an alert that arrives on the WebSocket feed ----
	wsCtx, wsCancel := context.WithTimeout(ctx, 10*time.Second)
	defer wsCancel()
	wsURL := "ws://" + httpAddr + "/api/ws"
	conn, _, err := websocket.Dial(wsCtx, wsURL, &websocket.DialOptions{HTTPHeader: http.Header{"Cookie": {api.cookieHeader()}}})
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	defer conn.CloseNow()

	if got := queryA(t, dnsAddr, "dns.google"); got != "203.0.113.77" {
		t.Fatalf("DoH host lookup answer = %q", got)
	}
	var wsAlert model.Alert
	gotAlert := false
	for i := 0; i < 10 && !gotAlert; i++ {
		var ev struct {
			Type    string          `json:"type"`
			Payload json.RawMessage `json:"payload"`
		}
		if err := wsjson.Read(wsCtx, conn, &ev); err != nil {
			t.Fatalf("ws read: %v", err)
		}
		if ev.Type != "alert" {
			continue
		}
		wsAlert = decode[model.Alert](t, ev.Payload)
		if wsAlert.AlertType == model.AlertExternalDNS && wsAlert.DeviceID == dev.ID {
			gotAlert = true
		}
	}
	if !gotAlert {
		t.Fatal("DoH alert never arrived over the daemon WebSocket")
	}
	if wsAlert.Severity != "warning" || wsAlert.Metadata["channel"] != "doh" || wsAlert.ID == 0 {
		t.Errorf("ws alert = %+v", wsAlert)
	}
	// The same alert is persisted and readable over REST.
	status, raw, _ = api.do(http.MethodGet, "/api/alerts?unread=1", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("alerts = %d %s", status, raw)
	}
	alerts := decode[struct {
		Alerts []model.Alert `json:"alerts"`
		Total  int           `json:"total"`
		Unread int64         `json:"unread"`
	}](t, raw)
	if alerts.Total != 1 || alerts.Unread != 1 || alerts.Alerts[0].ID != wsAlert.ID || alerts.Alerts[0].Title != wsAlert.Title {
		t.Errorf("persisted alerts = %+v", alerts)
	}

	// ---- bundle export from the live daemon ----
	status, raw, _ = api.do(http.MethodPatch, "/api/devices/"+dev.ID+"/policy", map[string]any{"custom_name": "API TV"}, nil)
	if status != http.StatusOK {
		t.Fatalf("patch custom name = %d %s", status, raw)
	}
	status, raw, hdr := api.do(http.MethodGet, "/api/bundle/export", nil, nil)
	if status != http.StatusOK || hdr.Get("X-Bundle-SHA256") == "" {
		t.Fatalf("bundle export = %d", status)
	}
	bundle := decode[model.ConfigBundle](t, raw)
	if len(bundle.Devices) != 1 || bundle.Devices[0].PrimaryMAC != "aa:bb:cc:dd:ee:40" || bundle.Devices[0].CustomName != "API TV" {
		t.Errorf("exported bundle devices = %+v", bundle.Devices)
	}

	// ---- logout works and the cookie no longer grants access ----
	status, raw, _ = api.do(http.MethodPost, "/api/logout", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("logout = %d %s", status, raw)
	}
	api.csrf = ""
	status, raw, _ = api.do(http.MethodGet, "/api/devices", nil, nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("devices after logout = %d %s", status, raw)
	}
}

// TestDaemonHTTPBindFailureIsNonFatal verifies a busy HTTP port does not stop
// the DNS sinkhole and daemon lifecycle.
func TestDaemonHTTPBindFailureIsNonFatal(t *testing.T) {
	dir := t.TempDir()
	up := startTestUpstream(t)
	d := newTestDaemon(t, dir, up.addr)
	// Occupy a TCP port, then point the daemon's HTTP listener at it.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	busyAddr := ln.Addr().String()
	d.cfg.HTTPAddr = busyAddr

	startDaemon(t, d)
	waitFor(t, "dns listener", d.DNSListening)
	if !d.DNSListening() {
		t.Fatal("dns listener not marked listening")
	}
	if got := queryA(t, d.DNSAddr(), "example.com"); got != "203.0.113.77" {
		t.Fatalf("DNS answer while HTTP bind fails = %q", got)
	}
	if got := d.HTTPAddr(); got != busyAddr {
		t.Errorf("HTTPAddr with failed bind = %q, want configured %q", got, busyAddr)
	}
	// The occupied port is held by our un-accepting listener, so a client with
	// a short timeout must not receive any HTTP response from the daemon.
	c := &http.Client{Timeout: 400 * time.Millisecond}
	if resp, err := c.Get("http://" + busyAddr + "/api/health"); err == nil {
		resp.Body.Close()
		t.Fatal("unexpectedly got an HTTP response on the occupied port")
	}
}
