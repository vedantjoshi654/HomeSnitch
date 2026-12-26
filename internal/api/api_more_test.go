package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/homesnitch/homesnitch/internal/dns"
	"github.com/homesnitch/homesnitch/internal/model"
	"github.com/homesnitch/homesnitch/internal/policy"
	"github.com/homesnitch/homesnitch/internal/storage"
)

func TestSchedulesAndPlaybooks(t *testing.T) {
	e := newTestEnv(t, nil)
	e.setup(testPassword)
	ctx := context.Background()
	tv, _ := seedCommon(t, e.store)

	// ---- validation ----
	bad := []map[string]any{
		{"name": "", "target_type": "class", "target_id": "D", "action": "quarantine", "start_hhmm": "21:00", "end_hhmm": "07:00", "days_mask": 127},
		{"name": "x", "target_type": "bogus", "target_id": "D", "action": "quarantine", "start_hhmm": "21:00", "end_hhmm": "07:00", "days_mask": 127},
		{"name": "x", "target_type": "class", "target_id": "Z", "action": "quarantine", "start_hhmm": "21:00", "end_hhmm": "07:00", "days_mask": 127},
		{"name": "x", "target_type": "device", "target_id": "", "action": "quarantine", "start_hhmm": "21:00", "end_hhmm": "07:00", "days_mask": 127},
		{"name": "x", "target_type": "class", "target_id": "D", "action": "nonsense", "start_hhmm": "21:00", "end_hhmm": "07:00", "days_mask": 127},
		{"name": "x", "target_type": "class", "target_id": "D", "action": "quarantine", "start_hhmm": "25:00", "end_hhmm": "07:00", "days_mask": 127},
		{"name": "x", "target_type": "class", "target_id": "D", "action": "quarantine", "start_hhmm": "21:00", "end_hhmm": "07:00", "days_mask": 999},
	}
	for i, body := range bad {
		status, raw := e.json(http.MethodPost, "/api/schedules", body, nil)
		if status != http.StatusBadRequest || errCode(t, raw) != "invalid_schedule" {
			t.Errorf("bad schedule #%d = %d %s", i, status, raw)
		}
	}

	// ---- create a schedule that is active right now for the TV's class ----
	nowT := time.Now()
	dayStart := time.Date(nowT.Year(), nowT.Month(), nowT.Day(), 0, 0, 0, 0, nowT.Location())
	startMin := int(nowT.Sub(dayStart).Minutes()) - 5
	endMin := (startMin + 30) % (24 * 60)
	if startMin < 0 {
		startMin, endMin = 0, 23*60+59
	}
	allDays := 127
	req := map[string]any{
		"name": "  Bedtime  ", "target_type": "class", "target_id": "A", "action": "quarantine",
		"start_hhmm": fmt.Sprintf("%02d:%02d", startMin/60, startMin%60),
		"end_hhmm":   fmt.Sprintf("%02d:%02d", endMin/60, endMin%60),
		"days_mask":  allDays, "enabled": true,
	}
	changesBefore := e.changes.Load()
	status, raw := e.json(http.MethodPost, "/api/schedules", req, nil)
	if status != http.StatusCreated {
		t.Fatalf("create schedule = %d %s", status, raw)
	}
	created := decodeBody[struct {
		Schedule model.Schedule `json:"schedule"`
	}](t, raw).Schedule
	if created.ID == "" || created.Name != "Bedtime" {
		t.Fatalf("created schedule = %+v", created)
	}
	if e.changes.Load() != changesBefore+1 {
		t.Errorf("OnConfigChanged after create = %d, want %d", e.changes.Load(), changesBefore+1)
	}
	// The policy engine reloaded, so the TV (class A changed? no: class B) --
	// tv is class B, so target the TV's class for the effective-flag check.
	// Change the schedule target to class B.
	req["target_id"] = "B"
	req["name"] = "Bedtime B"
	status, raw = e.json(http.MethodPut, "/api/schedules/"+created.ID, req, nil)
	if status != http.StatusOK {
		t.Fatalf("update schedule = %d %s", status, raw)
	}
	updated := decodeBody[struct {
		Schedule model.Schedule `json:"schedule"`
	}](t, raw).Schedule
	if updated.ID != created.ID || updated.Name != "Bedtime B" || updated.TargetID != "B" {
		t.Fatalf("updated schedule = %+v", updated)
	}
	dev, err := e.store.GetDevice(ctx, tv.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.policy.Apply(&dev, time.Now())
	if dev.ScheduleFlags&model.FlagDropAll == 0 || dev.EffectiveFlags&model.FlagDropAll == 0 {
		t.Errorf("schedule did not take effect after API update: schedule=0x%x effective=0x%x", dev.ScheduleFlags, dev.EffectiveFlags)
	}

	// list
	status, raw = e.json(http.MethodGet, "/api/schedules", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("list schedules = %d %s", status, raw)
	}
	list := decodeBody[struct {
		Schedules []model.Schedule `json:"schedules"`
	}](t, raw)
	if len(list.Schedules) != 1 || list.Schedules[0].ID != created.ID {
		t.Fatalf("schedules = %+v", list.Schedules)
	}

	// update errors
	status, raw = e.json(http.MethodPut, "/api/schedules/missing", req, nil)
	if status != http.StatusNotFound {
		t.Fatalf("update missing schedule = %d %s", status, raw)
	}
	reqBad := map[string]any{"name": "x", "target_type": "class", "target_id": "Z", "action": "quarantine", "start_hhmm": "21:00", "end_hhmm": "07:00", "days_mask": 1}
	status, raw = e.json(http.MethodPut, "/api/schedules/"+created.ID, reqBad, nil)
	if status != http.StatusBadRequest || errCode(t, raw) != "invalid_schedule" {
		t.Fatalf("update invalid schedule = %d %s", status, raw)
	}

	// If enabled=false the schedule stops affecting the device.
	req["enabled"] = false
	status, raw = e.json(http.MethodPut, "/api/schedules/"+created.ID, req, nil)
	if status != http.StatusOK {
		t.Fatalf("disable schedule = %d %s", status, raw)
	}
	dev, _ = e.store.GetDevice(ctx, tv.ID)
	e.policy.Apply(&dev, time.Now())
	if dev.ScheduleFlags != 0 {
		t.Errorf("disabled schedule still flags 0x%x", dev.ScheduleFlags)
	}

	// delete
	changesBefore = e.changes.Load()
	status, raw = e.json(http.MethodDelete, "/api/schedules/"+created.ID, nil, nil)
	if status != http.StatusOK {
		t.Fatalf("delete schedule = %d %s", status, raw)
	}
	if e.changes.Load() != changesBefore+1 {
		t.Errorf("OnConfigChanged after delete = %d, want %d", e.changes.Load(), changesBefore+1)
	}
	status, raw = e.json(http.MethodDelete, "/api/schedules/"+created.ID, nil, nil)
	if status != http.StatusNotFound {
		t.Fatalf("second delete = %d %s", status, raw)
	}

	// ---- playbooks ----
	status, raw = e.json(http.MethodGet, "/api/playbooks", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("get playbooks = %d %s", status, raw)
	}
	pb := decodeBody[struct {
		Playbooks map[string]bool `json:"playbooks"`
	}](t, raw).Playbooks
	for _, c := range []model.PolicyClass{model.ClassA, model.ClassB, model.ClassC, model.ClassD} {
		if v, ok := pb[string(c)]; !ok || v {
			t.Errorf("default playbook %s = %v (present=%v), want false", c, v, ok)
		}
	}
	status, raw = e.json(http.MethodPut, "/api/playbooks/C", map[string]any{"enabled": true}, nil)
	if status != http.StatusOK {
		t.Fatalf("set playbook C = %d %s", status, raw)
	}
	pb = decodeBody[struct {
		Playbooks map[string]bool `json:"playbooks"`
	}](t, raw).Playbooks
	if !pb["C"] {
		t.Errorf("playbook C not enabled: %v", pb)
	}
	// Stored in storage for the anomaly engine to read.
	storedPB := e.store.AllPlaybooks(ctx)
	if !storedPB["C"] {
		t.Errorf("storage playbook C = %v", storedPB)
	}
	status, raw = e.json(http.MethodPut, "/api/playbooks/Z", map[string]any{"enabled": true}, nil)
	if status != http.StatusBadRequest || errCode(t, raw) != "invalid_class" {
		t.Fatalf("invalid playbook class = %d %s", status, raw)
	}
	status, raw = e.json(http.MethodPut, "/api/playbooks/C", map[string]any{}, nil)
	if status != http.StatusBadRequest {
		t.Fatalf("playbook missing enabled = %d %s", status, raw)
	}
}

func TestSettingsListsBlocklistAndTelegram(t *testing.T) {
	// Fake blocklist host serving a hosts-format list.
	var listHits int
	var mu sync.Mutex
	listSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/hosts.txt" {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		listHits++
		mu.Unlock()
		_, _ = io.WriteString(w, "127.0.0.1 localhost\n0.0.0.0 ads.example.com\n0.0.0.0 tracker.example.net\n::1 v6.ads.example.com\n")
	}))
	defer listSrv.Close()

	dataDir := t.TempDir()
	notifier := &fakeNotifier{enabled: true, chatID: "-100123"}
	e := newTestEnv(t, nil)

	// The DNS server is constructed but not started: the API's list endpoints
	// and refresh trigger only need the ListManager, and skipping Start avoids
	// the automatic background refresh that would race with the assertions.
	dnsSrv, err := dns.NewServer(dns.Config{
		ListenAddr:      "127.0.0.1:0",
		DataDir:         dataDir,
		FetchEnabled:    true,
		RefreshInterval: time.Hour,
		Sources:         []dns.Source{{Name: "test-ads", URL: listSrv.URL + "/hosts.txt", Category: "ads", Format: dns.FormatHosts}},
		HTTPClient:      listSrv.Client(),
	}, e.store)
	if err != nil {
		t.Fatalf("dns.NewServer: %v", err)
	}
	e.srv.deps.DNS = dnsSrv
	e.srv.deps.Notifier = notifier
	e.notifier = notifier
	e.info["dns_addr"] = "192.168.1.2:53"
	e.setup(testPassword)

	// ---- settings ----
	status, raw := e.json(http.MethodGet, "/api/settings", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("settings = %d %s", status, raw)
	}
	settings := decodeBody[settingsResponse](t, raw)
	if settings.Version != "test-version" || settings.Interface != "eth0" || settings.HostIP != "192.168.1.2" {
		t.Errorf("settings runtime = %+v", settings)
	}
	if settings.HTTPAddr != e.info["http_addr"] || settings.DNSAddr != "192.168.1.2:53" || !settings.DNSListening {
		t.Errorf("settings addresses = http %q dns %q listening %v", settings.HTTPAddr, settings.DNSAddr, settings.DNSListening)
	}
	if !settings.EBPFActive || !settings.EBPFAttached || settings.EBPFError != "" {
		t.Errorf("settings ebpf = %+v", settings)
	}
	if settings.GeoIP == nil || !settings.GeoIP.CityDB || settings.DNSStats == nil || settings.DNSStats.TotalQueries != 42 {
		t.Errorf("settings geoip/dns stats = %+v / %+v", settings.GeoIP, settings.DNSStats)
	}
	if settings.Lists == nil || !settings.Lists.FetchEnabled || settings.Lists.BuiltinRules < 20 || settings.Lists.Rules < 20 {
		t.Errorf("settings lists = %+v", settings.Lists)
	}
	if !settings.Telegram.Configured || !settings.Telegram.ChatIDSet || len(settings.Playbooks) != 4 {
		t.Errorf("settings telegram/playbooks = %+v / %v", settings.Telegram, settings.Playbooks)
	}

	// ---- lists before any refresh: builtin telemetry only ----
	status, raw = e.json(http.MethodGet, "/api/lists", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("lists = %d %s", status, raw)
	}
	ls := decodeBody[dns.ListStatus](t, raw)
	if !ls.FetchEnabled || ls.Refreshing || ls.Rules != ls.BuiltinRules || len(ls.Sources) != 1 || ls.Sources[0].Name != "test-ads" {
		t.Fatalf("lists before refresh = %+v", ls)
	}
	if _, ok := ls.Categories["telemetry"]; !ok {
		t.Errorf("categories missing telemetry: %v", ls.Categories)
	}

	// ---- blocklist search ----
	status, raw = e.json(http.MethodGet, "/api/blocklist?q=google-analytics", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("blocklist search = %d %s", status, raw)
	}
	search := decodeBody[blocklistSearchResp](t, raw)
	if search.Total != ls.BuiltinRules || len(search.Results) == 0 || !strings.Contains(search.Results[0].Domain, "google-analytics") || search.Results[0].Category != "telemetry" {
		t.Errorf("blocklist search = %+v", search)
	}
	// Too-short query returns an empty (non-nil) result list.
	status, raw = e.json(http.MethodGet, "/api/blocklist?q=a", nil, nil)
	if status != http.StatusOK || !strings.Contains(string(raw), `"results":[]`) {
		t.Errorf("short search = %d %s", status, raw)
	}

	// ---- async refresh ----
	status, raw = e.json(http.MethodPost, "/api/lists/refresh", nil, nil)
	if status != http.StatusAccepted {
		t.Fatalf("refresh = %d %s", status, raw)
	}
	if !strings.Contains(string(raw), `"started":true`) {
		t.Errorf("refresh body = %s", raw)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		status, raw = e.json(http.MethodGet, "/api/lists", nil, nil)
		if status != http.StatusOK {
			t.Fatalf("lists poll = %d %s", status, raw)
		}
		ls = decodeBody[dns.ListStatus](t, raw)
		if !ls.Refreshing && ls.Rules > ls.BuiltinRules {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("refresh never completed: %+v", ls)
		}
		time.Sleep(25 * time.Millisecond)
	}
	if ls.Sources[0].Rules != 3 || ls.Sources[0].Error != "" || ls.LastRefresh == 0 {
		t.Errorf("source status after refresh = %+v last_refresh=%d", ls.Sources[0], ls.LastRefresh)
	}
	if ls.Rules != ls.BuiltinRules+3 {
		t.Errorf("rules after refresh = %d, want %d", ls.Rules, ls.BuiltinRules+3)
	}
	b, err := os.ReadFile(filepath.Join(dataDir, "lists", "test-ads.txt"))
	if err != nil || !strings.Contains(string(b), "ads.example.com") {
		t.Errorf("cached list file: err=%v content=%q", err, string(b))
	}
	// Newly downloaded rules are searchable.
	status, raw = e.json(http.MethodGet, "/api/blocklist?q=ads.example", nil, nil)
	search = decodeBody[blocklistSearchResp](t, raw)
	found := false
	for _, m := range search.Results {
		if m.Domain == "ads.example.com" && m.Category == "ads" {
			found = true
		}
	}
	if status != http.StatusOK || !found {
		t.Errorf("refreshed rule not searchable: %d %s", status, raw)
	}

	// ---- telegram test ----
	status, raw = e.json(http.MethodPost, "/api/settings/telegram/test", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("telegram test = %d %s", status, raw)
	}
	if len(notifier.sent) != 1 || !strings.Contains(notifier.sent[0], "test message") {
		t.Errorf("telegram sent = %v", notifier.sent)
	}
	notifier.sendErr = errors.New("bad token")
	status, raw = e.json(http.MethodPost, "/api/settings/telegram/test", nil, nil)
	if status != http.StatusBadGateway || errCode(t, raw) != "telegram_failed" {
		t.Fatalf("telegram failure = %d %s", status, raw)
	}
	notifier.sendErr = nil
	notifier.enabled = false
	notifier.note = "A Telegram bot token is set but the chat ID is missing."
	status, raw = e.json(http.MethodPost, "/api/settings/telegram/test", nil, nil)
	if status != http.StatusBadRequest || errCode(t, raw) != "telegram_not_configured" || !strings.Contains(string(raw), "chat ID is missing") {
		t.Fatalf("telegram disabled = %d %s", status, raw)
	}
}

func TestSettingsWithoutDNSOrNotifier(t *testing.T) {
	e := newTestEnv(t, func(d *Deps, _ *testEnv) { d.DNS = nil })
	status, raw := e.json(http.MethodGet, "/api/settings", nil, nil)
	if status != http.StatusPreconditionRequired {
		t.Fatalf("settings before setup = %d", status)
	}
	e.setup(testPassword)
	status, raw = e.json(http.MethodGet, "/api/settings", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("settings = %d %s", status, raw)
	}
	st := decodeBody[settingsResponse](t, raw)
	if st.Lists != nil || st.Telegram.Configured || st.Telegram.Note == "" {
		t.Errorf("settings without dns/notifier = %+v", st)
	}
	status, raw = e.json(http.MethodGet, "/api/lists", nil, nil)
	if status != http.StatusServiceUnavailable || errCode(t, raw) != "dns_unavailable" {
		t.Fatalf("lists without dns = %d %s", status, raw)
	}
	status, raw = e.json(http.MethodPost, "/api/lists/refresh", nil, nil)
	if status != http.StatusServiceUnavailable {
		t.Fatalf("refresh without dns = %d %s", status, raw)
	}
	status, raw = e.json(http.MethodGet, "/api/blocklist?q=doubleclick", nil, nil)
	if status != http.StatusOK || !strings.Contains(string(raw), `"results":[]`) {
		t.Fatalf("blocklist without dns = %d %s", status, raw)
	}
}

type blocklistSearchResp struct {
	Query      string          `json:"query"`
	Results    []dns.RuleMatch `json:"results"`
	Total      int             `json:"total"`
	Categories map[string]int  `json:"categories"`
	LoadedAt   int64           `json:"loaded_at"`
}

func TestRefreshListsFetchDisabledAndInProgress(t *testing.T) {
	// A blocklist host that blocks until released, so the first refresh stays
	// in progress while the second request arrives.
	release := make(chan struct{})
	var hits int
	var mu sync.Mutex
	listSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		<-release
		_, _ = io.WriteString(w, "0.0.0.0 blocked.example.com\n")
	}))
	defer listSrv.Close()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()

	dataDir := t.TempDir()
	noFetch := newTestEnv(t, func(d *Deps, _ *testEnv) {
		cfg := dns.Config{
			ListenAddr: "127.0.0.1:0", DataDir: t.TempDir(), FetchEnabled: false,
			RefreshInterval: time.Hour, Sources: []dns.Source{},
		}
		s, err := dns.NewServer(cfg, d.Store)
		if err != nil {
			t.Fatalf("dns.NewServer: %v", err)
		}
		d.DNS = s
	})
	noFetch.setup(testPassword)
	status, raw := noFetch.json(http.MethodPost, "/api/lists/refresh", nil, nil)
	if status != http.StatusConflict || errCode(t, raw) != "fetch_disabled" {
		t.Fatalf("refresh with fetch disabled = %d %s", status, raw)
	}
	status, raw = noFetch.json(http.MethodGet, "/api/lists", nil, nil)
	if ls := decodeBody[dns.ListStatus](t, raw); status != http.StatusOK || ls.FetchEnabled || len(ls.Sources) != 0 {
		t.Fatalf("lists fetch disabled = %d %s", status, raw)
	}

	// Second env with fetch enabled and a slow source. The DNS server is not
	// started, so only the API's explicit refresh calls hit the slow host.
	slow := newTestEnv(t, func(d *Deps, _ *testEnv) {
		cfg := dns.Config{
			ListenAddr: "127.0.0.1:0", DataDir: dataDir, FetchEnabled: true,
			RefreshInterval: time.Hour,
			Sources:         []dns.Source{{Name: "slow", URL: listSrv.URL + "/slow.txt", Category: "ads", Format: dns.FormatDomains}},
			HTTPClient:      listSrv.Client(),
		}
		s, err := dns.NewServer(cfg, d.Store)
		if err != nil {
			t.Fatalf("dns.NewServer: %v", err)
		}
		d.DNS = s
	})
	slow.setup(testPassword)
	status, raw = slow.json(http.MethodPost, "/api/lists/refresh", nil, nil)
	if status != http.StatusAccepted || !strings.Contains(string(raw), `"started":true`) {
		t.Fatalf("first slow refresh = %d %s", status, raw)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		status, raw = slow.json(http.MethodGet, "/api/lists", nil, nil)
		if ls := decodeBody[dns.ListStatus](t, raw); ls.Refreshing {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("refresh never reported in progress: %d %s", status, raw)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// A second request while running does not start another download and does
	// not crash.
	status, raw = slow.json(http.MethodPost, "/api/lists/refresh", nil, nil)
	if status != http.StatusAccepted || !strings.Contains(string(raw), `"started":false`) {
		t.Fatalf("second refresh while running = %d %s", status, raw)
	}
	close(release)
	deadline = time.Now().Add(10 * time.Second)
	for {
		// Poll the API until the background goroutine clears refreshing.
		time.Sleep(20 * time.Millisecond)
		status, raw = slow.json(http.MethodGet, "/api/lists", nil, nil)
		ls := decodeBody[dns.ListStatus](t, raw)
		if !ls.Refreshing && ls.Rules > ls.BuiltinRules {
			if status != http.StatusOK || ls.Sources[0].Rules != 1 {
				t.Fatalf("slow refresh final = %d %s", status, raw)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("slow refresh never finished: %s", raw)
		}
	}
	// The API started the background job; a raw ListManager.Refresh call while
	// one is running reports ErrRefreshInProgress (covered in dns tests). Give
	// the goroutine a moment to clear its own running flag, then verify another
	// API refresh starts again.
	deadline = time.Now().Add(5 * time.Second)
	for {
		status, raw = slow.json(http.MethodPost, "/api/lists/refresh", nil, nil)
		if status == http.StatusAccepted && strings.Contains(string(raw), `"started":true`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("refresh restart after completion = %d %s", status, raw)
		}
		time.Sleep(20 * time.Millisecond)
	}
	deadline = time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		h := hits
		mu.Unlock()
		status, raw = slow.json(http.MethodGet, "/api/lists", nil, nil)
		ls := decodeBody[dns.ListStatus](t, raw)
		if h >= 2 && !ls.Refreshing {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("second refresh did not complete: hits=%d %s", h, raw)
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	gotHits := hits
	mu.Unlock()
	if gotHits != 2 {
		t.Errorf("blocklist host hits = %d, want 2", gotHits)
	}
}

func TestBundleExportImport(t *testing.T) {
	src := newTestEnv(t, nil)
	src.setup(testPassword)
	ctx := context.Background()
	tv, cam := seedCommon(t, src.store)
	// Create real configuration: custom names, classes, override, schedule, playbook.
	status, raw := src.json(http.MethodPatch, "/api/devices/"+tv.ID+"/policy", map[string]any{
		"custom_name": "Living Room TV", "policy_class": "A", "block_telemetry": true, "is_lan_only": true, "arp_intercept": false,
	}, nil)
	if status != http.StatusOK {
		t.Fatalf("patch tv = %d %s", status, raw)
	}
	status, raw = src.json(http.MethodPost, "/api/devices/"+tv.ID+"/overrides", map[string]string{"domain": "allow.example.com", "action": "allow"}, nil)
	if status != http.StatusOK {
		t.Fatalf("add override = %d %s", status, raw)
	}
	status, raw = src.json(http.MethodPost, "/api/schedules", map[string]any{
		"name": "School nights", "target_type": "class", "target_id": "D", "action": "quarantine",
		"start_hhmm": "21:00", "end_hhmm": "07:00", "days_mask": 0b0011111, "enabled": true,
	}, nil)
	if status != http.StatusCreated {
		t.Fatalf("add schedule = %d %s", status, raw)
	}
	status, raw = src.json(http.MethodPut, "/api/playbooks/B", map[string]any{"enabled": true}, nil)
	if status != http.StatusOK {
		t.Fatalf("enable playbook = %d %s", status, raw)
	}
	// Quarantine the camera so the bundle carries the manual flag too.
	status, raw = src.json(http.MethodPatch, "/api/devices/"+cam.ID+"/policy", map[string]any{"is_quarantined": true}, nil)
	if status != http.StatusOK {
		t.Fatalf("quarantine cam = %d %s", status, raw)
	}

	// ---- export ----
	status, raw, hdr := src.request(http.MethodGet, "/api/bundle/export", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("export = %d %s", status, raw)
	}
	if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("export content-type = %q", ct)
	}
	if cd := hdr.Get("Content-Disposition"); !strings.Contains(cd, "attachment") || !strings.Contains(cd, ".json") {
		t.Errorf("export content-disposition = %q", cd)
	}
	bundle := decodeBody[model.ConfigBundle](t, raw)
	if bundle.SchemaVersion != policy.BundleSchemaVersion || len(bundle.Devices) != 2 || len(bundle.Overrides) != 1 || len(bundle.Schedules) != 1 {
		t.Fatalf("exported bundle shape = %+v", bundle)
	}
	if bundle.SHA256 == "" || hdr.Get("X-Bundle-SHA256") != bundle.SHA256 {
		t.Errorf("sha header %q vs bundle %q", hdr.Get("X-Bundle-SHA256"), bundle.SHA256)
	}
	if err := policy.VerifyBundle(bundle); err != nil {
		t.Fatalf("exported bundle does not verify: %v", err)
	}
	if !bundle.Playbooks["B"] {
		t.Errorf("bundle playbooks = %v", bundle.Playbooks)
	}
	var tvBD *model.BundleDevice
	for i := range bundle.Devices {
		if bundle.Devices[i].PrimaryMAC == "aa:bb:cc:00:00:01" {
			tvBD = &bundle.Devices[i]
		}
	}
	if tvBD == nil || tvBD.CustomName != "Living Room TV" || tvBD.PolicyClass != model.ClassA || !tvBD.BlockTelemetry {
		t.Fatalf("tv bundle device = %+v", tvBD)
	}
	if bundle.Overrides[0].Domain != "allow.example.com" || bundle.Overrides[0].Action != "allow" || bundle.Overrides[0].DeviceID == "" {
		t.Errorf("bundle override = %+v", bundle.Overrides[0])
	}

	// ---- import rejected cases leave the destination untouched ----
	// Devices themselves are discovered, not created by a bundle: an owner
	// config bundle patches devices that already exist by primary MAC. Seed
	// the same two MACs in the destination with no owner configuration yet;
	// their device IDs differ from the source IDs, which also proves overrides
	// are re-keyed by MAC.
	dest := newTestEnv(t, nil)
	dest.setup(testPassword)
	destTV, _ := seedCommon(t, dest.store)
	if destTV.ID == tv.ID {
		t.Fatalf("source and destination device IDs unexpectedly match: %s", destTV.ID)
	}
	beforeRejected, err := dest.store.GetDevice(ctx, destTV.ID)
	if err != nil {
		t.Fatal(err)
	}

	// Invalid JSON.
	status, raw, _ = dest.request(http.MethodPost, "/api/bundle/import", []byte("{not json"), func(r *http.Request) { r.Header.Set("Content-Type", "application/json") })
	if status != http.StatusBadRequest || errCode(t, raw) != "invalid_json" {
		t.Fatalf("import invalid json = %d %s", status, raw)
	}
	// Unrelated JSON object.
	status, raw = dest.json(http.MethodPost, "/api/bundle/import", map[string]any{"hello": "world"}, nil)
	if status != http.StatusBadRequest || errCode(t, raw) != "invalid_bundle" {
		t.Fatalf("import unrelated json = %d %s", status, raw)
	}
	// Tampered content: valid JSON + schema but signature no longer matches.
	tampered := bundle
	tampered.Devices = append([]model.BundleDevice(nil), bundle.Devices...)
	tampered.Devices[0].CustomName = "Evil Corp"
	tamperedRaw, _ := json.Marshal(tampered)
	status, raw, _ = dest.request(http.MethodPost, "/api/bundle/import", tamperedRaw, func(r *http.Request) { r.Header.Set("Content-Type", "application/json") })
	if status != http.StatusBadRequest || errCode(t, raw) != "invalid_signature" {
		t.Fatalf("import tampered = %d %s", status, raw)
	}
	if devs, _ := dest.store.ListDevices(ctx); len(devs) != 2 {
		t.Fatalf("rejected import changed devices: %+v", devs)
	}
	if got, err := dest.store.GetDevice(ctx, destTV.ID); err != nil ||
		got.CustomName != beforeRejected.CustomName || got.PolicyClass != beforeRejected.PolicyClass ||
		got.IsQuarantined != beforeRejected.IsQuarantined || got.BlockTelemetry != beforeRejected.BlockTelemetry ||
		got.IsLanOnly != beforeRejected.IsLanOnly || got.BypassUntil != beforeRejected.BypassUntil {
		t.Fatalf("rejected import changed destination device: before=%+v after=%+v err=%v", beforeRejected, got, err)
	}
	if ovs, _ := dest.store.ListDomainOverrides(ctx, destTV.ID); len(ovs) != 0 {
		t.Fatalf("rejected import created overrides: %+v", ovs)
	}
	if scheds, _ := dest.store.ListSchedules(ctx); len(scheds) != 0 {
		t.Fatalf("rejected import created schedules: %+v", scheds)
	}
	// Unsupported schema version (checked before signature, so no valid-signature bundle is needed to reach it).
	badSchema := bundle
	badSchema.SchemaVersion = 99
	badSchemaRaw, _ := json.Marshal(badSchema)
	status, raw, _ = dest.request(http.MethodPost, "/api/bundle/import", badSchemaRaw, func(r *http.Request) { r.Header.Set("Content-Type", "application/json") })
	if status != http.StatusBadRequest || errCode(t, raw) != "unsupported_schema" {
		t.Fatalf("import bad schema = %d %s", status, raw)
	}
	// Missing signature.
	unsigned := bundle
	unsigned.SHA256 = ""
	unsignedRaw, _ := json.Marshal(unsigned)
	status, raw, _ = dest.request(http.MethodPost, "/api/bundle/import", unsignedRaw, func(r *http.Request) { r.Header.Set("Content-Type", "application/json") })
	if status != http.StatusBadRequest || errCode(t, raw) != "invalid_bundle" {
		t.Fatalf("import unsigned = %d %s", status, raw)
	}
	if dest.changes.Load() != 0 {
		t.Errorf("rejected imports triggered OnConfigChanged %d times", dest.changes.Load())
	}

	// ---- import into a destination that already discovered the devices ----
	status, raw, _ = dest.request(http.MethodPost, "/api/bundle/import", raw2(raw, bundle), func(r *http.Request) { r.Header.Set("Content-Type", "application/json") })
	if status != http.StatusOK {
		t.Fatalf("import = %d %s", status, raw)
	}
	res := decodeBody[struct {
		OK        bool            `json:"ok"`
		Devices   int             `json:"devices"`
		Overrides int             `json:"overrides"`
		Schedules int             `json:"schedules"`
		Playbooks map[string]bool `json:"playbooks"`
		SHA256    string          `json:"sha256"`
	}](t, raw)
	if !res.OK || res.Devices != 2 || res.Overrides != 1 || res.Schedules != 1 || res.SHA256 != bundle.SHA256 || !res.Playbooks["B"] {
		t.Fatalf("import response = %+v", res)
	}
	if dest.changes.Load() != 1 {
		t.Errorf("OnConfigChanged after import = %d, want 1", dest.changes.Load())
	}
	// Overrides are keyed by primary MAC, so they land on the new device ID.
	devs, err := dest.store.ListDevices(ctx)
	if err != nil || len(devs) != 2 {
		t.Fatalf("devices after import = %v err=%v", devs, err)
	}
	var newTV model.Device
	for _, d := range devs {
		if d.PrimaryMAC == "aa:bb:cc:00:00:01" {
			newTV = d
		}
	}
	if newTV.ID == "" || newTV.ID != destTV.ID || newTV.CustomName != "Living Room TV" || newTV.PolicyClass != model.ClassA || !newTV.BlockTelemetry {
		t.Fatalf("imported tv = %+v (dest id %s)", newTV, destTV.ID)
	}
	if newTV.IsQuarantined || newTV.IsLanOnly {
		t.Errorf("import unexpectedly set non-bundle device flags: %+v", newTV)
	}
	// The API surfaces the imported state on the new IDs.
	status, raw = dest.json(http.MethodGet, "/api/devices/"+newTV.ID, nil, nil)
	if status != http.StatusOK {
		t.Fatalf("imported device detail = %d %s", status, raw)
	}
	detail := decodeBody[model.DeviceDetail](t, raw)
	if len(detail.Overrides) != 1 || detail.Overrides[0].Domain != "allow.example.com" || detail.Overrides[0].Action != "allow" || detail.Overrides[0].DeviceID != destTV.ID {
		t.Errorf("imported overrides = %+v (want device %s, not source %s)", detail.Overrides, destTV.ID, tv.ID)
	}
	status, raw = dest.json(http.MethodGet, "/api/schedules", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("imported schedules = %d", status)
	}
	if sl := decodeBody[struct {
		Schedules []model.Schedule `json:"schedules"`
	}](t, raw); len(sl.Schedules) != 1 || sl.Schedules[0].Name != "School nights" {
		t.Errorf("imported schedules = %+v", sl.Schedules)
	}
	status, raw = dest.json(http.MethodGet, "/api/playbooks", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("imported playbooks = %d", status)
	}
	if pb := decodeBody[struct {
		Playbooks map[string]bool `json:"playbooks"`
	}](t, raw).Playbooks; !pb["B"] || pb["C"] {
		t.Errorf("imported playbooks = %v", pb)
	}
	// The source camera's quarantine (not part of a bundle) was not exported
	// and does not appear in the destination; the bundle only carries owner
	// configuration fields.
	for _, d := range devs {
		if d.PrimaryMAC == "aa:bb:cc:00:00:02" && (d.IsQuarantined || d.PolicyClass != model.ClassC) {
			t.Errorf("destination camera changed beyond bundle fields: %+v", d)
		}
	}
	// The policy engine's schedule was reloaded, so evaluating against a
	// Class D device during the configured window reflects the schedule.
	probe := model.Device{PolicyClass: model.ClassD}
	evalAt := time.Date(2026, 1, 5, 22, 0, 0, 0, time.Local) // Monday 22:00, inside 21:00-07:00
	dest.policy.Apply(&probe, evalAt)
	if probe.ScheduleFlags&model.FlagDropAll == 0 {
		t.Errorf("imported schedule not active in destination policy engine: schedule=0x%x", probe.ScheduleFlags)
	}
}

// raw2 re-marshals a bundle for upload.
func raw2(_ []byte, b model.ConfigBundle) []byte {
	out, _ := json.Marshal(b)
	return out
}

func TestWebSocketAlertsAndOverview(t *testing.T) {
	prev := wsOverviewPeriod
	wsOverviewPeriod = 120 * time.Millisecond
	defer func() { wsOverviewPeriod = prev }()

	e := newTestEnv(t, nil)
	e.setup(testPassword)
	tv, _ := seedCommon(t, e.store)

	dial := func(header http.Header) (*websocket.Conn, *http.Response, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		wsURL := "ws" + strings.TrimPrefix(e.hs.URL, "http") + "/api/ws"
		return websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: header})
	}

	// Without auth the upgrade is refused with 401.
	if _, resp, err := dial(nil); err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated ws dial: err=%v resp=%v", err, resp)
	}

	// Cookie session connects.
	conn, resp, err := dial(http.Header{"Cookie": {e.cookieHeader()}})
	if err != nil {
		t.Fatalf("ws dial: %v resp=%v", err, resp)
	}
	defer conn.CloseNow()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// First event is a periodic overview snapshot.
	var ev model.WSEvent
	if err := wsjson.Read(ctx, conn, &ev); err != nil {
		t.Fatalf("read overview event: %v", err)
	}
	if ev.Type != "overview" || ev.TS == 0 {
		t.Fatalf("first event = type %q ts %d", ev.Type, ev.TS)
	}
	ovRaw, err := json.Marshal(ev.Payload)
	if err != nil {
		t.Fatalf("payload marshal: %v", err)
	}
	ov := decodeBody[model.Overview](t, ovRaw)
	if ov.TotalDevices != 2 || ov.TotalQueries24h != 5 || ov.BlockedQueries24h != 2 || ov.Interface != "eth0" {
		t.Errorf("overview event payload = %+v", ov)
	}

	// Published alert arrives on the socket.
	alert := model.Alert{ID: 77, TS: time.Now().Unix(), DeviceID: tv.ID, AlertType: model.AlertExternalDNS, Severity: "warning", Title: "DNS bypass attempt", PlainMessage: "Sent DNS to 8.8.8.8"}
	e.srv.PublishAlert(alert)
	got := false
	for i := 0; i < 8 && !got; i++ {
		if err := wsjson.Read(ctx, conn, &ev); err != nil {
			t.Fatalf("read alert event: %v", err)
		}
		if ev.Type != "alert" {
			continue
		}
		payload, _ := json.Marshal(ev.Payload)
		a := decodeBody[model.Alert](t, payload)
		if a.ID == 77 && a.Title == "DNS bypass attempt" && a.Severity == "warning" {
			got = true
		}
	}
	if !got {
		t.Fatal("alert event never delivered over websocket")
	}

	// Two concurrent clients both receive the same alert.
	conn2, _, err := dial(http.Header{"Cookie": {e.cookieHeader()}})
	if err != nil {
		t.Fatalf("second ws dial: %v", err)
	}
	defer conn2.CloseNow()
	// Drain until the second client's writer is registered (it gets at least
	// one overview or alert within a few ticks).
	var wg sync.WaitGroup
	for _, c := range []*websocket.Conn{conn, conn2} {
		wg.Add(1)
		go func(c *websocket.Conn) {
			defer wg.Done()
			// Wait briefly so the second client is fully registered.
			time.Sleep(50 * time.Millisecond)
		}(c)
	}
	wg.Wait()
	alert2 := alert
	alert2.ID = 78
	alert2.Title = "Second alert"
	e.srv.PublishAlert(alert2)
	for idx, c := range []*websocket.Conn{conn, conn2} {
		seen := false
		for i := 0; i < 20 && !seen; i++ {
			if err := wsjson.Read(ctx, c, &ev); err != nil {
				t.Fatalf("client %d read: %v", idx, err)
			}
			if ev.Type == "alert" {
				payload, _ := json.Marshal(ev.Payload)
				if a := decodeBody[model.Alert](t, payload); a.ID == 78 {
					seen = true
				}
			}
		}
		if !seen {
			t.Errorf("client %d never received alert 78", idx)
		}
	}

	// Closing the server unblocks connected clients and is idempotent.
	e.srv.Close()
	e.srv.Close()
	readCtx, readCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer readCancel()
	for {
		if err := wsjson.Read(readCtx, conn, &ev); err != nil {
			break
		}
	}
	// Publishing after close must not panic.
	e.srv.PublishAlert(alert)
}

func TestStaticSPAAndHeaders(t *testing.T) {
	e := newTestEnv(t, nil)

	// Index at /.
	status, raw, hdr := e.request(http.MethodGet, "/", nil, nil)
	if status != http.StatusOK || !strings.Contains(string(raw), "HomeSnitch") {
		t.Fatalf("GET / = %d body=%q", status, raw)
	}
	if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("GET / content-type = %q", ct)
	}
	if hdr.Get("Cache-Control") != "no-cache" {
		t.Errorf("GET / cache-control = %q", hdr.Get("Cache-Control"))
	}
	// Security headers on both static and API routes.
	for _, path := range []string{"/", "/api/health"} {
		_, _, h := e.request(http.MethodGet, path, nil, nil)
		if h.Get("X-Content-Type-Options") != "nosniff" || h.Get("X-Frame-Options") != "DENY" ||
			h.Get("Referrer-Policy") != "no-referrer" || !strings.Contains(h.Get("Content-Security-Policy"), "default-src 'self'") {
			t.Errorf("security headers on %s = %v", path, h)
		}
	}
	// Client-side route falls back to the same HTML shell.
	status, fallback, hdr := e.request(http.MethodGet, "/devices/some-id", nil, nil)
	if status != http.StatusOK || string(fallback) != string(raw) || !strings.HasPrefix(hdr.Get("Content-Type"), "text/html") {
		t.Fatalf("SPA fallback = %d ct=%q same=%v", status, hdr.Get("Content-Type"), string(fallback) == string(raw))
	}
	// HEAD returns headers only.
	status, headBody, _ := e.request(http.MethodHead, "/", nil, nil)
	if status != http.StatusOK || len(headBody) != 0 {
		t.Errorf("HEAD / = %d body len %d", status, len(headBody))
	}
	// Unknown API route is JSON 404, never the SPA shell.
	status, raw, hdr = e.request(http.MethodGet, "/api/does-not-exist", nil, nil)
	if status != http.StatusNotFound || errCode(t, raw) != "not_found" || !strings.HasPrefix(hdr.Get("Content-Type"), "application/json") {
		t.Errorf("unknown api = %d %q %s", status, hdr.Get("Content-Type"), raw)
	}
	status, raw, _ = e.request(http.MethodGet, "/api", nil, nil)
	if status != http.StatusNotFound {
		t.Errorf("GET /api = %d %s", status, raw)
	}
	// Wrong method on a known endpoint returns a JSON 405.
	status, raw, _ = e.request(http.MethodDelete, "/api/health", nil, nil)
	if status != http.StatusMethodNotAllowed || errCode(t, raw) != "method_not_allowed" {
		t.Errorf("DELETE /api/health = %d %s", status, raw)
	}
	// Wrong method on static path.
	status, raw, _ = e.request(http.MethodPost, "/", nil, nil)
	if status != http.StatusMethodNotAllowed {
		t.Errorf("POST / = %d %s", status, raw)
	}
	// Path traversal cannot escape the embed root.
	status, raw, _ = e.request(http.MethodGet, "/..%2f..%2fgo.mod", nil, nil)
	if status == http.StatusOK && strings.Contains(string(raw), "module github.com/homesnitch") {
		t.Fatal("path traversal leaked go.mod")
	}
	// No-store on API JSON responses.
	_, _, h := e.request(http.MethodGet, "/api/health", nil, nil)
	if h.Get("Cache-Control") != "no-store" {
		t.Errorf("api cache-control = %q", h.Get("Cache-Control"))
	}
}

func TestDecodeJSONHelpers(t *testing.T) {
	// Direct unit checks for the shared body decoder edge cases.
	cases := []struct {
		name   string
		body   string
		ctype  string
		wantOK bool
	}{
		{"valid", `{"a":1}`, "application/json", true},
		{"valid with charset", `{"a":1}`, "application/json; charset=utf-8", true},
		{"valid no content type", `{"a":1}`, "", true},
		{"empty", ``, "application/json", false},
		{"trailing object", `{"a":1}{"b":2}`, "application/json", false},
		{"garbage", `nope`, "application/json", false},
		{"wrong type", `{"a":1}`, "text/plain", false},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tc.body))
		if tc.ctype != "" {
			req.Header.Set("Content-Type", tc.ctype)
		}
		rec := httptest.NewRecorder()
		var dst struct {
			A int `json:"a"`
		}
		err := decodeJSON(rec, req, &dst)
		if (err == nil) != tc.wantOK {
			t.Errorf("%s: err=%v wantOK=%v", tc.name, err, tc.wantOK)
		}
	}
	// Oversized body is rejected.
	big := `{"a":"` + strings.Repeat("x", 2<<20) + `"}`
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(big))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	var dst map[string]any
	if err := decodeJSON(rec, req, &dst); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("oversized decode err = %v", err)
	}
	// normalizeDomain edge cases.
	for in, want := range map[string]string{
		"Example.COM.":       "example.com",
		"*.Sub.Example.com":  "sub.example.com",
		" local-host.local ": "local-host.local",
	} {
		got, err := normalizeDomain(in)
		if err != nil || got != want {
			t.Errorf("normalizeDomain(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", ".", "..", "a..b", ".leading.com", "has space.com", "http://x.com", strings.Repeat("a", 254)} {
		if got, err := normalizeDomain(bad); err == nil {
			t.Errorf("normalizeDomain(%q) = %q, want error", bad, got)
		}
	}
	_ = storage.ErrNotFound
}
