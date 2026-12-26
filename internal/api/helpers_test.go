package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/homesnitch/homesnitch/internal/dns"
	"github.com/homesnitch/homesnitch/internal/enrich"
	"github.com/homesnitch/homesnitch/internal/model"
	"github.com/homesnitch/homesnitch/internal/policy"
	"github.com/homesnitch/homesnitch/internal/storage"
)

const testPassword = "correct-horse-battery"

type testEnv struct {
	t        *testing.T
	store    *storage.Store
	policy   *policy.Engine
	srv      *Server
	hs       *httptest.Server
	client   *http.Client
	jar      *cookiejar.Jar
	csrf     string
	changes  atomic.Int64
	info     map[string]any
	arpOn    bool
	notifier *fakeNotifier
}

type fakeNotifier struct {
	enabled bool
	chatID  string
	note    string
	sendErr error
	sent    []string
}

func (f *fakeNotifier) Enabled() bool  { return f.enabled }
func (f *fakeNotifier) ChatID() string { return f.chatID }
func (f *fakeNotifier) Note() string   { return f.note }
func (f *fakeNotifier) Send(_ context.Context, s string) error {
	f.sent = append(f.sent, s)
	return f.sendErr
}

func defaultInfo() map[string]any {
	return map[string]any{
		"version":               "test-version",
		"interface":             "eth0",
		"host_ip":               "192.168.1.2",
		"lan_subnet":            "192.168.1.0/24",
		"ebpf_active":           true,
		"ebpf_attached":         true,
		"ebpf_error":            "",
		"arp_intercept_enabled": false,
		"uptime_seconds":        int64(123),
		"dns_addr":              "192.168.1.2:53",
		"dns_listening":         true,
		"geoip":                 enrich.GeoStatus{CityDB: true, ASNDB: true, CityPath: "/data/geoip/GeoLite2-City.mmdb"},
		"dns_stats":             dns.Stats{TotalQueries: 42, Blocked: 5, Rules: 26},
	}
}

func newTestEnv(t *testing.T, configure func(*Deps, *testEnv)) *testEnv {
	t.Helper()
	store, err := storage.OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	pol := policy.NewEngine(store, time.Now)
	jar, _ := cookiejar.New(nil)
	e := &testEnv{
		t:      t,
		store:  store,
		policy: pol,
		jar:    jar,
		info:   defaultInfo(),
		client: &http.Client{Jar: jar, Timeout: 15 * time.Second},
	}
	deps := Deps{
		Store:   store,
		Policy:  pol,
		Version: "test-version",
		Info:    func() map[string]any { return e.info },
		OnConfigChanged: func(ctx context.Context) {
			e.changes.Add(1)
		},
		Now: time.Now,
	}
	if configure != nil {
		configure(&deps, e)
	}
	e.arpOn = deps.EnableARPIntercept
	if deps.Notifier != nil {
		if fn, ok := deps.Notifier.(*fakeNotifier); ok {
			e.notifier = fn
		}
	}
	e.srv = New(deps)
	e.hs = httptest.NewServer(e.srv.Handler())
	e.info["http_addr"] = strings.TrimPrefix(e.hs.URL, "http://")
	t.Cleanup(func() {
		e.srv.Close()
		e.hs.Close()
		_ = store.Close()
	})
	return e
}

// request performs an HTTP call with the env's cookie jar. Unless a test sets
// X-CSRF-Token explicitly (even to ""), mutating cookie requests get the
// current CSRF token automatically.
func (e *testEnv) request(method, path string, raw []byte, mutate func(*http.Request)) (int, []byte, http.Header) {
	e.t.Helper()
	var rdr io.Reader
	if raw != nil {
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, e.hs.URL+path, rdr)
	if err != nil {
		e.t.Fatal(err)
	}
	if raw != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if mutate != nil {
		mutate(req)
	}
	if isMutating(method) {
		if _, has := req.Header["X-Csrf-Token"]; !has && e.csrf != "" && req.Header.Get("Authorization") == "" {
			req.Header.Set("X-CSRF-Token", e.csrf)
		}
	}
	resp, err := e.client.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, body, resp.Header
}

func (e *testEnv) json(method, path string, body any, mutate func(*http.Request)) (int, []byte) {
	e.t.Helper()
	var raw []byte
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		if err != nil {
			e.t.Fatal(err)
		}
	}
	status, b, _ := e.request(method, path, raw, mutate)
	return status, b
}

func (e *testEnv) setup(password string) sessionResponse {
	e.t.Helper()
	status, body := e.json(http.MethodPost, "/api/setup", map[string]string{"password": password}, nil)
	if status != http.StatusCreated {
		e.t.Fatalf("setup status = %d body=%s", status, body)
	}
	var sr sessionResponse
	if err := json.Unmarshal(body, &sr); err != nil {
		e.t.Fatalf("decode setup response: %v (%s)", err, body)
	}
	if !sr.Authenticated || sr.CSRFToken == "" || sr.SetupRequired {
		e.t.Fatalf("setup session = %+v", sr)
	}
	e.csrf = sr.CSRFToken
	return sr
}

func (e *testEnv) login(password string) (int, []byte) {
	e.t.Helper()
	return e.json(http.MethodPost, "/api/login", map[string]string{"password": password}, nil)
}

func decodeBody[T any](t *testing.T, body []byte) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode %T: %v (body: %s)", out, err, body)
	}
	return out
}

func errCode(t *testing.T, body []byte) string {
	t.Helper()
	var eb errorBody
	if err := json.Unmarshal(body, &eb); err != nil {
		t.Fatalf("decode error body: %v (%s)", err, body)
	}
	return eb.Error
}

func seedDevice(t *testing.T, store *storage.Store, obs model.DiscoveryObservation) model.Device {
	t.Helper()
	dev, _, err := store.UpsertDiscovered(context.Background(), obs)
	if err != nil {
		t.Fatalf("seed device %s: %v", obs.MAC, err)
	}
	return dev
}

func (e *testEnv) cookieHeader() string {
	e.t.Helper()
	u, err := url.Parse(e.hs.URL)
	if err != nil {
		e.t.Fatal(err)
	}
	var parts []string
	for _, c := range e.client.Jar.Cookies(u) {
		parts = append(parts, c.Name+"="+c.Value)
	}
	return strings.Join(parts, "; ")
}

func (e *testEnv) newCookieClient() *http.Client {
	e.t.Helper()
	jar, _ := cookiejar.New(nil)
	u, err := url.Parse(e.hs.URL)
	if err != nil {
		e.t.Fatal(err)
	}
	jar.SetCookies(u, e.client.Jar.Cookies(u))
	return &http.Client{Jar: jar, Timeout: 15 * time.Second}
}

// seedCommon inserts two devices, traffic, DNS logs and alerts through real
// storage APIs. It returns the devices (tv class B, camera class C).
func seedCommon(t *testing.T, store *storage.Store) (tv, cam model.Device) {
	t.Helper()
	ctx := context.Background()
	now := time.Now()
	tv = seedDevice(t, store, model.DiscoveryObservation{
		MAC: "AA:BB:CC:00:00:01", IP: "192.168.1.21", Hostname: "living-room-tv", Vendor: "Acme",
		DeviceType: "TV", PolicyClass: model.ClassB, LastSeen: now.Unix(),
	})
	cam = seedDevice(t, store, model.DiscoveryObservation{
		MAC: "aa:bb:cc:00:00:02", IP: "192.168.1.22", Hostname: "porch-camera", Vendor: "Acme",
		DeviceType: "Camera", PolicyClass: model.ClassC, LastSeen: now.Unix() - 30,
	})
	bucket := storage.FloorBucket(now.Unix())
	if err := store.UpsertTrafficBatch(ctx, []model.TrafficRecord{
		{BucketTS: bucket, DeviceID: tv.ID, DstIP: "81.2.69.142", DstPort: 443, Proto: "tcp", Country: "GB", ASNOrg: "Example ISP", BytesOut: 1000, BytesIn: 5000, Packets: 10},
		{BucketTS: bucket, DeviceID: tv.ID, DstIP: "192.168.1.5", DstPort: 80, Proto: "tcp", Country: "LAN", ASNOrg: "Local network", BytesOut: 200, BytesIn: 300, Packets: 4},
		{BucketTS: bucket - 3600, DeviceID: tv.ID, DstIP: "81.2.69.142", DstPort: 443, Proto: "tcp", Country: "GB", ASNOrg: "Example ISP", BytesOut: 500, BytesIn: 700, Packets: 6},
		{BucketTS: bucket, DeviceID: cam.ID, DstIP: "175.16.199.1", DstPort: 443, Proto: "tcp", Country: "CN", ASNOrg: "Some Cloud", BytesOut: 300, BytesIn: 900, Packets: 7},
	}); err != nil {
		t.Fatalf("seed traffic: %v", err)
	}
	if err := store.InsertDNSLogs(ctx, []model.DNSLog{
		{TS: now.Unix() - 60, DeviceID: tv.ID, Domain: "www.google-analytics.com", QType: "A", Category: "telemetry", Action: "blocked"},
		{TS: now.Unix() - 50, DeviceID: tv.ID, Domain: "doubleclick.net", QType: "A", Category: "ads", Action: "blocked"},
		{TS: now.Unix() - 40, DeviceID: tv.ID, Domain: "example.com", QType: "A", Category: "clean", Action: "allowed"},
		{TS: now.Unix() - 30, DeviceID: cam.ID, Domain: "app-measurement.com", QType: "A", Category: "telemetry", Action: "bypassed"},
		{TS: now.Unix() - 20, DeviceID: cam.ID, Domain: "example.org", QType: "AAAA", Category: "clean", Action: "allowed"},
	}); err != nil {
		t.Fatalf("seed dns: %v", err)
	}
	return tv, cam
}
