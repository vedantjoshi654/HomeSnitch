package daemon

import (
	"context"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/homesnitch/homesnitch/internal/model"
)

func TestDaemonNoGoroutineLeakOnRepeatedRestart(t *testing.T) {
	up := startTestUpstream(t)

	// Warm up one cycle first so global runtime/stdlib background workers settle.
	for cycle := 0; cycle < 3; cycle++ {
		d := newTestDaemon(t, t.TempDir(), up.addr)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- d.Run(ctx) }()
		waitFor(t, "dns listener", d.DNSListening)
		waitFor(t, "http listener", func() bool {
			a := d.HTTPAddr()
			return a != "" && a != "127.0.0.1:0"
		})
		cancel()
		err := <-done
		if closeErr := d.Close(); closeErr != nil {
			t.Fatalf("cycle %d Close: %v", cycle, closeErr)
		}
		if err != nil {
			t.Fatalf("cycle %d Run error: %v", cycle, err)
		}
	}

	// Measure baseline after warmup, then run two more cycles and assert goroutine
	// count does not grow unboundedly.
	time.Sleep(100 * time.Millisecond)
	runtime.GC()
	baseline := runtime.NumGoroutine()

	for cycle := 0; cycle < 2; cycle++ {
		d := newTestDaemon(t, t.TempDir(), up.addr)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- d.Run(ctx) }()
		waitFor(t, "dns listener", d.DNSListening)
		cancel()
		<-done
		_ = d.Close()
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseline+2 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("goroutine leak suspected: baseline=%d after_cycles=%d", baseline, runtime.NumGoroutine())
}

func TestDaemonAPIv1TokenWSAndAndroidSync(t *testing.T) {
	ctx := context.Background()
	up := startTestUpstream(t)
	d := newTestDaemon(t, t.TempDir(), up.addr)
	startDaemon(t, d)

	waitFor(t, "http listener", func() bool {
		a := d.HTTPAddr()
		return a != "" && a != "127.0.0.1:0"
	})
	base := "http://" + d.HTTPAddr()
	api := newAPIClient(t, base)

	// Setup via /api/v1/auth/setup.
	status, raw, _ := api.do(http.MethodPost, "/api/v1/auth/setup", map[string]string{"password": "v1-test-password"}, nil)
	if status != http.StatusCreated {
		t.Fatalf("v1 setup = %d %s", status, raw)
	}
	sess := decode[struct {
		CSRFToken string `json:"csrf_token"`
	}](t, raw)
	api.csrf = sess.CSRFToken

	// Create companion bearer token.
	status, raw, _ = api.do(http.MethodPost, "/api/v1/tokens", map[string]string{"name": "Android Test"}, nil)
	if status != http.StatusCreated {
		t.Fatalf("create token = %d %s", status, raw)
	}
	tokResp := decode[struct {
		Token struct {
			Token string `json:"token"`
		} `json:"token"`
		Pairing struct {
			Payload string `json:"payload"`
		} `json:"pairing"`
	}](t, raw)
	bearer := tokResp.Token.Token
	if !strings.Contains(tokResp.Pairing.Payload, "base_url") {
		t.Fatalf("pairing payload missing base_url: %s", tokResp.Pairing.Payload)
	}

	// Android companion syncs its local VpnService shield summary over Bearer auth.
	status, raw, _ = api.do(http.MethodPost, "/api/v1/android/sync", model.AndroidSyncReport{
		DeviceName:   "Pixel 9",
		Platform:     "android",
		ShieldActive: true,
		TotalQueries: 500,
		BlockedCount: 120,
		RulesCount:   195000,
	}, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+bearer)
		r.Header.Del("X-CSRF-Token")
	})
	if status != http.StatusOK {
		t.Fatalf("android sync = %d %s", status, raw)
	}
	status, raw, _ = api.do(http.MethodGet, "/api/v1/android/sync", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+bearer)
	})
	if status != http.StatusOK || !strings.Contains(string(raw), "Pixel 9") {
		t.Fatalf("get android syncs = %d %s", status, raw)
	}

	// Bearer token can connect to /api/v1/ws and receive live traffic_tick events.
	wsCtx, wsCancel := context.WithTimeout(ctx, 5*time.Second)
	defer wsCancel()
	conn, _, err := websocket.Dial(wsCtx, "ws://"+d.HTTPAddr()+"/api/v1/ws", &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + bearer}},
	})
	if err != nil {
		t.Fatalf("bearer ws dial: %v", err)
	}
	defer conn.CloseNow()

	d.publishTrafficTick(time.Now(), 1024, 4096, 12, 3)
	var ev model.WSEvent
	if err := wsjson.Read(wsCtx, conn, &ev); err != nil {
		t.Fatalf("ws read traffic_tick: %v", err)
	}
	if ev.Type != "traffic_tick" {
		t.Fatalf("ws event type = %q, want traffic_tick", ev.Type)
	}
}
