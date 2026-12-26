package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/homesnitch/homesnitch/internal/model"
	"github.com/homesnitch/homesnitch/internal/policy"
	"github.com/homesnitch/homesnitch/internal/storage"
	"golang.org/x/crypto/bcrypt"
)

func TestSetupGateLoginAndSessions(t *testing.T) {
	e := newTestEnv(t, nil)

	// ---- before setup everything protected answers 428 ----
	status, body := e.json(http.MethodGet, "/api/devices", nil, nil)
	if status != http.StatusPreconditionRequired || errCode(t, body) != "setup_required" {
		t.Fatalf("GET /api/devices before setup = %d %s", status, body)
	}
	status, body = e.json(http.MethodPost, "/api/login", map[string]string{"password": "whatever1"}, nil)
	if status != http.StatusPreconditionRequired || errCode(t, body) != "setup_required" {
		t.Fatalf("POST /api/login before setup = %d %s", status, body)
	}
	status, body = e.json(http.MethodPost, "/api/schedules", map[string]any{"name": "x"}, nil)
	if status != http.StatusPreconditionRequired {
		t.Fatalf("POST /api/schedules before setup = %d %s", status, body)
	}
	status, body = e.json(http.MethodGet, "/api/health", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("health = %d", status)
	}
	health := decodeBody[map[string]any](t, body)
	if health["ok"] != true || health["setup_required"] != true || health["version"] != "test-version" {
		t.Fatalf("health body = %s", body)
	}
	status, body = e.json(http.MethodGet, "/api/session", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("session before setup = %d", status)
	}
	sess := decodeBody[sessionResponse](t, body)
	if !sess.SetupRequired || sess.Authenticated || sess.CSRFToken != "" {
		t.Fatalf("session before setup = %+v", sess)
	}

	// ---- setup validation ----
	status, body = e.json(http.MethodPost, "/api/setup", map[string]string{"password": "short"}, nil)
	if status != http.StatusBadRequest || errCode(t, body) != "weak_password" {
		t.Fatalf("weak password setup = %d %s", status, body)
	}
	status, body = e.json(http.MethodPost, "/api/setup", map[string]string{"password": strings.Repeat("a", 73)}, nil)
	if status != http.StatusBadRequest || errCode(t, body) != "weak_password" {
		t.Fatalf("long password setup = %d %s", status, body)
	}
	// Malformed JSON and wrong content type.
	status, body, _ = e.request(http.MethodPost, "/api/setup", []byte("{not json"), nil)
	if status != http.StatusBadRequest || errCode(t, body) != "bad_request" {
		t.Fatalf("bad json setup = %d %s", status, body)
	}
	status, body, _ = e.request(http.MethodPost, "/api/setup", []byte(`{"password":"`+testPassword+`"}`), func(r *http.Request) {
		r.Header.Set("Content-Type", "text/plain")
	})
	if status != http.StatusBadRequest {
		t.Fatalf("text/plain setup = %d %s", status, body)
	}
	if e.srv.passwordIsSet(context.Background()) {
		t.Fatal("password marked set after rejected setup attempts")
	}

	// ---- successful setup creates a bcrypt(12) hash and a session ----
	sr := e.setup(testPassword)
	if sr.Method != "session" || sr.Name != "admin" || sr.Version != "test-version" {
		t.Fatalf("setup response = %+v", sr)
	}
	hash, err := e.store.GetConfig(context.Background(), passwordConfigKey)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$2a$12$") && !strings.HasPrefix(hash, "$2b$12$") {
		t.Fatalf("stored hash is not bcrypt cost 12: %q", hash[:min(7, len(hash))])
	}
	cost, err := bcrypt.Cost([]byte(hash))
	if err != nil || cost != 12 {
		t.Fatalf("bcrypt cost = %d err=%v", cost, err)
	}
	if _, err := e.store.GetConfig(context.Background(), passwordSetAtKey); err != nil {
		t.Fatalf("password_set_at missing: %v", err)
	}
	// Second setup is refused.
	status, body = e.json(http.MethodPost, "/api/setup", map[string]string{"password": "another-password"}, nil)
	if status != http.StatusConflict || errCode(t, body) != "already_setup" {
		t.Fatalf("second setup = %d %s", status, body)
	}

	// Session endpoint reflects the cookie session and returns the CSRF token.
	status, body = e.json(http.MethodGet, "/api/session", nil, nil)
	cur := decodeBody[sessionResponse](t, body)
	if status != http.StatusOK || cur.SetupRequired || !cur.Authenticated || cur.Method != "session" || cur.CSRFToken != e.csrf {
		t.Fatalf("session after setup = %d %+v", status, cur)
	}
	if status, _ := e.json(http.MethodGet, "/api/devices", nil, nil); status != http.StatusOK {
		t.Fatalf("devices with session = %d", status)
	}

	// Unauthenticated caller (no jar) is rejected.
	anon := &http.Client{Timeout: 5 * time.Second}
	resp, err := anon.Get(e.hs.URL + "/api/devices")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous devices = %d", resp.StatusCode)
	}
	resp, err = anon.Get(e.hs.URL + "/api/health")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("anonymous health = %d", resp.StatusCode)
	}

	// ---- CSRF is required for cookie-authenticated mutations ----
	validSched := map[string]any{
		"name": "Bedtime", "target_type": "class", "target_id": "D", "action": "quarantine",
		"start_hhmm": "21:00", "end_hhmm": "07:00", "days_mask": 127, "enabled": true,
	}
	status, body = e.json(http.MethodPost, "/api/schedules", validSched, func(r *http.Request) {
		r.Header.Set("X-CSRF-Token", "")
	})
	if status != http.StatusForbidden || errCode(t, body) != "csrf_failed" {
		t.Fatalf("missing CSRF = %d %s", status, body)
	}
	status, body = e.json(http.MethodPost, "/api/schedules", validSched, func(r *http.Request) {
		r.Header.Set("X-CSRF-Token", "deadbeef")
	})
	if status != http.StatusForbidden || errCode(t, body) != "csrf_failed" {
		t.Fatalf("wrong CSRF = %d %s", status, body)
	}
	status, body = e.json(http.MethodPost, "/api/schedules", validSched, nil)
	if status != http.StatusCreated {
		t.Fatalf("valid CSRF create = %d %s", status, body)
	}
	// GET requests never need the CSRF header.
	status, _ = e.json(http.MethodGet, "/api/schedules", nil, func(r *http.Request) {
		r.Header.Set("X-CSRF-Token", "")
	})
	if status != http.StatusOK {
		t.Fatalf("GET schedules with empty CSRF header = %d", status)
	}

	// ---- logout invalidates the session and clears the cookie ----
	status, body, hdr := e.request(http.MethodPost, "/api/logout", nil, nil)
	if status != http.StatusOK || len(hdr.Values("Set-Cookie")) == 0 || !strings.Contains(hdr.Get("Set-Cookie"), "Max-Age=0") {
		t.Fatalf("logout = %d %s set-cookie=%q", status, body, hdr.Get("Set-Cookie"))
	}
	e.csrf = ""
	status, body = e.json(http.MethodGet, "/api/devices", nil, nil)
	if status != http.StatusUnauthorized || errCode(t, body) != "unauthorized" {
		t.Fatalf("devices after logout = %d %s", status, body)
	}
	status, _ = e.json(http.MethodGet, "/api/session", nil, nil)
	if got := decodeBody[sessionResponse](t, body); got.Authenticated {
		t.Fatalf("session still authenticated after logout: %+v", got)
	}

	// ---- login rate limiting ----
	for i := 0; i < maxLoginFailures; i++ {
		status, body = e.login("wrong-password")
		if status != http.StatusUnauthorized || errCode(t, body) != "invalid_password" {
			t.Fatalf("wrong login #%d = %d %s", i+1, status, body)
		}
	}
	status, body = e.login(testPassword)
	if status != http.StatusTooManyRequests || errCode(t, body) != "rate_limited" {
		t.Fatalf("login while locked = %d %s", status, body)
	}
	eb := decodeBody[errorBody](t, body)
	if eb.RetryAfter <= 0 {
		t.Fatalf("rate limited body missing retry_after: %s", body)
	}
	// Even the right password is refused during the block.
	status, _ = e.login(testPassword)
	if status != http.StatusTooManyRequests {
		t.Fatalf("right password during lock = %d, want 429", status)
	}
	// After the block expires (modeled by a fresh limiter) login succeeds.
	e.srv.limiter = newLoginLimiter()
	status, body = e.login(testPassword)
	if status != http.StatusOK {
		t.Fatalf("login after expiry = %d %s", status, body)
	}
	lr := decodeBody[sessionResponse](t, body)
	if !lr.Authenticated || lr.CSRFToken == "" {
		t.Fatalf("login response = %+v", lr)
	}
	e.csrf = lr.CSRFToken
	status, _ = e.json(http.MethodGet, "/api/devices", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("devices after login = %d", status)
	}
}

func TestLoginLimiterUnit(t *testing.T) {
	l := newLoginLimiter()
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < maxLoginFailures; i++ {
		if ok, _ := l.allowed("1.2.3.4", now); !ok {
			t.Fatalf("attempt %d unexpectedly blocked", i+1)
		}
		l.fail("1.2.3.4", now)
	}
	if ok, retry := l.allowed("1.2.3.4", now); ok || retry != loginBlock {
		t.Fatalf("after max failures: ok=%v retry=%v", ok, retry)
	}
	// Other addresses are unaffected.
	if ok, _ := l.allowed("5.6.7.8", now); !ok {
		t.Fatal("other IP blocked")
	}
	// Block expires.
	later := now.Add(loginBlock + time.Second)
	if ok, _ := l.allowed("1.2.3.4", later); !ok {
		t.Fatal("still blocked after block duration")
	}
	// Success clears the record.
	l.succeed("5.6.7.8")
	// Old failures fall out of the window.
	for i := 0; i < maxLoginFailures-1; i++ {
		l.fail("9.9.9.9", now)
	}
	if ok, _ := l.allowed("9.9.9.9", now.Add(loginWindow+time.Second)); !ok {
		t.Fatal("stale failures still counted")
	}
}

func TestTokenAuthAndAdminRestrictions(t *testing.T) {
	e := newTestEnv(t, nil)
	e.setup(testPassword)
	ctx := context.Background()
	dev := seedDevice(t, e.store, model.DiscoveryObservation{
		MAC: "aa:bb:cc:11:22:33", IP: "192.168.1.50", Hostname: "phone", PolicyClass: model.ClassD, LastSeen: time.Now().Unix(),
	})

	// Creating a token needs the CSRF header even with a valid session.
	status, body := e.json(http.MethodPost, "/api/tokens", map[string]string{"name": "Pixel 8"}, func(r *http.Request) {
		r.Header.Set("X-CSRF-Token", "")
	})
	if status != http.StatusForbidden || errCode(t, body) != "csrf_failed" {
		t.Fatalf("token create without CSRF = %d %s", status, body)
	}
	status, body = e.json(http.MethodPost, "/api/tokens", map[string]string{"name": "  "}, nil)
	if status != http.StatusBadRequest {
		t.Fatalf("empty token name = %d %s", status, body)
	}
	status, body = e.json(http.MethodPost, "/api/tokens", map[string]string{"name": "Pixel 8"}, nil)
	if status != http.StatusCreated {
		t.Fatalf("token create = %d %s", status, body)
	}
	created := decodeBody[struct {
		Token   model.APIToken `json:"token"`
		Pairing pairingInfo    `json:"pairing"`
	}](t, body)
	token := created.Token.Token
	if !strings.HasPrefix(token, "hsn_") || len(token) != 4+48 {
		t.Fatalf("token format = %q", token)
	}
	if created.Token.Name != "Pixel 8" || created.Token.ID == "" || created.Token.RevokedAt != 0 {
		t.Fatalf("token metadata = %+v", created.Token)
	}
	if created.Pairing.URL != e.hs.URL || created.Pairing.Token != token {
		t.Fatalf("pairing = %+v (server %s)", created.Pairing, e.hs.URL)
	}
	var payload struct {
		V     int    `json:"v"`
		URL   string `json:"url"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal([]byte(created.Pairing.Payload), &payload); err != nil {
		t.Fatalf("pairing payload: %v", err)
	}
	if payload.V != 1 || payload.URL != e.hs.URL || payload.Token != token {
		t.Fatalf("pairing payload = %+v", payload)
	}
	// Storage keeps only the SHA-256 hash.
	if _, err := e.store.APITokenByHash(ctx, hashToken(token)); err != nil {
		t.Fatalf("token hash not found: %v", err)
	}
	if _, err := e.store.APITokenByHash(ctx, hashToken("hsn_wrong")); err == nil {
		t.Fatal("unknown token hash resolved")
	}
	raw, _ := json.Marshal(created.Token)
	if strings.Contains(string(raw), token) {
		// Plaintext only appears because this struct was just created; lists
		// below must never include it.
	}
	status, body = e.json(http.MethodGet, "/api/tokens", nil, nil)
	if status != http.StatusOK || strings.Contains(string(body), token) {
		t.Fatalf("token list leaked plaintext or failed: %d %s", status, body)
	}

	// Bearer requests work without cookies or CSRF.
	e.csrf = ""
	e.jar = nil
	e.client.Jar = nil
	status, body = e.json(http.MethodGet, "/api/devices", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+token)
	})
	if status != http.StatusOK {
		t.Fatalf("bearer devices = %d %s", status, body)
	}
	status, body = e.json(http.MethodGet, "/api/overview", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+token)
	})
	if status != http.StatusOK {
		t.Fatalf("bearer overview = %d %s", status, body)
	}
	// Bearer can mutate device policy without a CSRF token.
	status, body = e.json(http.MethodPatch, "/api/devices/"+dev.ID+"/policy", map[string]any{"is_lan_only": true}, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+token)
	})
	if status != http.StatusOK {
		t.Fatalf("bearer policy patch = %d %s", status, body)
	}
	// Touch recorded last_used_at.
	toks, _ := e.store.ListAPITokens(ctx)
	if len(toks) != 1 || toks[0].LastUsedAt == 0 {
		t.Fatalf("token last_used_at not updated: %+v", toks)
	}

	// Admin endpoints reject bearer tokens.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/tokens"},
		{http.MethodPost, "/api/tokens"},
		{http.MethodGet, "/api/bundle/export"},
		{http.MethodPost, "/api/bundle/import"},
		{http.MethodPost, "/api/settings/telegram/test"},
		{http.MethodPost, "/api/lists/refresh"},
	} {
		status, body = e.json(tc.method, tc.path, map[string]any{}, func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer "+token)
		})
		if status != http.StatusForbidden || errCode(t, body) != "session_required" {
			t.Errorf("%s %s with bearer = %d %s", tc.method, tc.path, status, body)
		}
	}

	// Invalid credentials.
	status, body = e.json(http.MethodGet, "/api/devices", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer hsn_deadbeef")
	})
	if status != http.StatusUnauthorized || errCode(t, body) != "invalid_token" {
		t.Fatalf("bad bearer = %d %s", status, body)
	}
	status, body = e.json(http.MethodGet, "/api/devices", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
	})
	if status != http.StatusUnauthorized || errCode(t, body) != "invalid_token" {
		t.Fatalf("basic auth = %d %s", status, body)
	}

	// Revocation works via a browser session and takes effect immediately.
	e.csrf = ""
	e.jar, _ = cookiejar.New(nil)
	e.client.Jar = e.jar
	status, body = e.login(testPassword)
	if status != http.StatusOK {
		t.Fatalf("re-login = %d %s", status, body)
	}
	e.csrf = decodeBody[sessionResponse](t, body).CSRFToken
	status, body = e.json(http.MethodGet, "/api/tokens", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("list tokens = %d %s", status, body)
	}
	listed := decodeBody[struct {
		Tokens []model.APIToken `json:"tokens"`
	}](t, body)
	if len(listed.Tokens) != 1 || listed.Tokens[0].ID != created.Token.ID || listed.Tokens[0].Token != "" {
		t.Fatalf("listed tokens = %+v", listed.Tokens)
	}
	status, body = e.json(http.MethodDelete, "/api/tokens/"+created.Token.ID, nil, nil)
	if status != http.StatusOK {
		t.Fatalf("revoke = %d %s", status, body)
	}
	status, body = e.json(http.MethodDelete, "/api/tokens/"+created.Token.ID, nil, nil)
	if status != http.StatusNotFound {
		t.Fatalf("second revoke = %d %s", status, body)
	}
	status, body = e.json(http.MethodGet, "/api/devices", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+token)
	})
	if status != http.StatusUnauthorized || errCode(t, body) != "invalid_token" {
		t.Fatalf("revoked bearer = %d %s", status, body)
	}
	// The session cookie was cleared before the bearer tests, so confirm the
	// admin session still works for normal calls.
	status, _ = e.json(http.MethodGet, "/api/devices", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("session after bearer tests = %d", status)
	}
}

func TestDeviceEndpoints(t *testing.T) {
	e := newTestEnv(t, nil)
	e.setup(testPassword)
	ctx := context.Background()
	now := time.Now()
	tv, cam := seedCommon(t, e.store)

	// ---- list ----
	status, body := e.json(http.MethodGet, "/api/devices", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("list devices = %d %s", status, body)
	}
	list := decodeBody[struct {
		Devices     []model.DeviceSummary `json:"devices"`
		GeneratedAt int64                 `json:"generated_at"`
	}](t, body)
	if len(list.Devices) != 2 {
		t.Fatalf("device count = %d", len(list.Devices))
	}
	var tvRow, camRow model.DeviceSummary
	for _, d := range list.Devices {
		switch d.ID {
		case tv.ID:
			tvRow = d
		case cam.ID:
			camRow = d
		}
	}
	if tvRow.Name() != "living-room-tv" || tvRow.CurrentIP != "192.168.1.21" {
		t.Fatalf("tv row = %+v", tvRow)
	}
	if tvRow.BytesOut24h != 1700 || tvRow.BytesIn24h != 6000 || tvRow.BytesTotal24h != 7700 {
		t.Errorf("tv traffic aggregates = out %d in %d total %d, want 1700/6000/7700", tvRow.BytesOut24h, tvRow.BytesIn24h, tvRow.BytesTotal24h)
	}
	if tvRow.BlockedDNS24h != 2 || tvRow.TotalDNS24h != 3 || tvRow.BypassedDNS24h != 0 {
		t.Errorf("tv dns aggregates = blocked %d total %d bypassed %d", tvRow.BlockedDNS24h, tvRow.TotalDNS24h, tvRow.BypassedDNS24h)
	}
	if tvRow.ManualFlags != model.FlagExtDNS {
		t.Errorf("tv manual flags = 0x%x, want FlagExtDNS (class B, block telemetry)", tvRow.ManualFlags)
	}
	if camRow.ManualFlags != model.FlagLogLateral|model.FlagExtDNS {
		t.Errorf("cam manual flags = 0x%x, want LogLateral|ExtDNS", camRow.ManualFlags)
	}
	if camRow.BypassedDNS24h != 1 || camRow.TotalDNS24h != 2 {
		t.Errorf("cam dns aggregates = %+v", camRow)
	}
	// Filtering by class and search text.
	status, body = e.json(http.MethodGet, "/api/devices?class=C", nil, nil)
	if filtered := decodeBody[struct {
		Devices []model.DeviceSummary `json:"devices"`
	}](t, body); status != http.StatusOK || len(filtered.Devices) != 1 || filtered.Devices[0].ID != cam.ID {
		t.Fatalf("class filter = %d %s", status, body)
	}
	status, body = e.json(http.MethodGet, "/api/devices?q=porch", nil, nil)
	if filtered := decodeBody[struct {
		Devices []model.DeviceSummary `json:"devices"`
	}](t, body); status != http.StatusOK || len(filtered.Devices) != 1 || filtered.Devices[0].ID != cam.ID {
		t.Fatalf("text filter = %d %s", status, body)
	}

	// ---- detail ----
	status, body = e.json(http.MethodGet, "/api/devices/"+tv.ID, nil, nil)
	if status != http.StatusOK {
		t.Fatalf("device detail = %d %s", status, body)
	}
	detail := decodeBody[model.DeviceDetail](t, body)
	if detail.ID != tv.ID || detail.Name() != "living-room-tv" {
		t.Fatalf("detail identity = %+v", detail.Device)
	}
	if len(detail.Hourly) != 2 {
		t.Fatalf("hourly points = %d, want 2: %+v", len(detail.Hourly), detail.Hourly)
	}
	if detail.Hourly[0].TS%3600 != 0 || detail.Hourly[0].BytesOut != 500 {
		t.Errorf("first hourly point = %+v", detail.Hourly[0])
	}
	if len(detail.TopDestinations) != 2 {
		t.Fatalf("top destinations = %+v", detail.TopDestinations)
	}
	top0 := detail.TopDestinations[0]
	if top0.DstIP != "81.2.69.142" || top0.Country != "GB" || top0.BytesOut != 1500 || top0.BytesIn != 5700 || top0.Bytes != 7200 {
		t.Errorf("top destination = %+v", top0)
	}
	if detail.TopExternal == nil || detail.TopExternal.DstIP != "81.2.69.142" {
		t.Errorf("top external = %+v", detail.TopExternal)
	}
	if len(detail.RecentDNS) != 3 {
		t.Fatalf("recent dns = %d, want 3", len(detail.RecentDNS))
	}
	if detail.RecentDNS[0].Domain != "example.com" || detail.RecentDNS[0].Action != "allowed" {
		t.Errorf("recent dns newest = %+v", detail.RecentDNS[0])
	}
	if detail.TotalToday != 3 || detail.BlockedToday != 2 {
		t.Errorf("today counts = total %d blocked %d", detail.TotalToday, detail.BlockedToday)
	}
	if detail.PlainSummary == "" || !strings.Contains(detail.PlainSummary, "living-room-tv") {
		t.Errorf("plain summary = %q", detail.PlainSummary)
	}
	if len(detail.MACs) != 1 || detail.MACs[0] != "aa:bb:cc:00:00:01" {
		t.Errorf("macs = %v", detail.MACs)
	}
	if detail.Summary.ID != tv.ID || detail.Summary.BytesTotal24h != 7700 || detail.Summary.EffectiveFlags != detail.EffectiveFlags {
		t.Errorf("summary = %+v", detail.Summary)
	}
	if detail.Overrides == nil || detail.BypassDomains == nil {
		t.Errorf("nil slices in detail: overrides=%v bypass=%v", detail.Overrides, detail.BypassDomains)
	}
	// The camera has an unresolved top destination (CN) but no LAN-only mix.
	status, body = e.json(http.MethodGet, "/api/devices/"+cam.ID, nil, nil)
	if status != http.StatusOK {
		t.Fatalf("cam detail = %d", status)
	}
	camDetail := decodeBody[model.DeviceDetail](t, body)
	if len(camDetail.BypassDomains) != 1 || camDetail.BypassDomains[0].Domain != "app-measurement.com" || camDetail.BypassDomains[0].Count != 1 {
		t.Errorf("cam bypass domains = %+v", camDetail.BypassDomains)
	}
	if camDetail.TopExternal == nil || camDetail.TopExternal.Country != "CN" {
		t.Errorf("cam top external = %+v", camDetail.TopExternal)
	}
	// Missing device.
	status, body = e.json(http.MethodGet, "/api/devices/nope", nil, nil)
	if status != http.StatusNotFound || errCode(t, body) != "not_found" {
		t.Fatalf("missing device = %d %s", status, body)
	}

	// ---- policy PATCH ----
	changesBefore := e.changes.Load()
	status, body = e.json(http.MethodPatch, "/api/devices/"+tv.ID+"/policy", map[string]any{
		"custom_name": "Living Room TV", "policy_class": "A", "block_telemetry": false,
	}, nil)
	if status != http.StatusOK {
		t.Fatalf("patch policy = %d %s", status, body)
	}
	patched := decodeBody[struct {
		Device model.Device `json:"device"`
	}](t, body).Device
	if patched.CustomName != "Living Room TV" || patched.PolicyClass != model.ClassA || patched.BlockTelemetry {
		t.Fatalf("patched device = %+v", patched)
	}
	if patched.EffectiveFlags != 0 || patched.ManualFlags != 0 {
		t.Errorf("class A without telemetry block flags = manual 0x%x effective 0x%x", patched.ManualFlags, patched.EffectiveFlags)
	}
	if e.changes.Load() != changesBefore+1 {
		t.Errorf("OnConfigChanged calls = %d, want %d", e.changes.Load(), changesBefore+1)
	}
	stored, _ := e.store.GetDevice(ctx, tv.ID)
	if stored.CustomName != "Living Room TV" || stored.PolicyClass != model.ClassA || stored.BlockTelemetry {
		t.Fatalf("stored device after patch = %+v", stored)
	}
	// Quarantine clears lan_only.
	status, body = e.json(http.MethodPatch, "/api/devices/"+tv.ID+"/policy", map[string]any{"is_lan_only": true}, nil)
	if status != http.StatusOK {
		t.Fatalf("lan_only patch = %d %s", status, body)
	}
	status, body = e.json(http.MethodPatch, "/api/devices/"+tv.ID+"/policy", map[string]any{"is_quarantined": true}, nil)
	patched = decodeBody[struct {
		Device model.Device `json:"device"`
	}](t, body).Device
	if !patched.IsQuarantined || patched.IsLanOnly || patched.EffectiveFlags&model.FlagDropAll == 0 {
		t.Fatalf("quarantine patch = %+v", patched)
	}
	// Invalid class and unknown device.
	status, body = e.json(http.MethodPatch, "/api/devices/"+tv.ID+"/policy", map[string]any{"policy_class": "Z"}, nil)
	if status != http.StatusBadRequest || errCode(t, body) != "invalid_class" {
		t.Fatalf("invalid class patch = %d %s", status, body)
	}
	status, body = e.json(http.MethodPatch, "/api/devices/missing/policy", map[string]any{"is_lan_only": true}, nil)
	if status != http.StatusNotFound {
		t.Fatalf("patch missing device = %d %s", status, body)
	}
	status, body, _ = e.request(http.MethodPatch, "/api/devices/"+tv.ID+"/policy", []byte("{oops"), nil)
	if status != http.StatusBadRequest {
		t.Fatalf("patch malformed = %d %s", status, body)
	}

	// ---- ARP interception gating ----
	status, body = e.json(http.MethodPatch, "/api/devices/"+cam.ID+"/policy", map[string]any{"arp_intercept": true}, nil)
	if status != http.StatusConflict || errCode(t, body) != "arp_disabled" {
		t.Fatalf("arp without global flag = %d %s", status, body)
	}
	// Clear the device quarantine for the ARP tests.
	status, _ = e.json(http.MethodPatch, "/api/devices/"+tv.ID+"/policy", map[string]any{"is_quarantined": false}, nil)
	if status != http.StatusOK {
		t.Fatal("failed to clear quarantine")
	}

	// ---- bypass ----
	status, body = e.json(http.MethodPost, "/api/devices/"+tv.ID+"/bypass", map[string]any{"minutes": 30}, nil)
	if status != http.StatusOK {
		t.Fatalf("set bypass = %d %s", status, body)
	}
	bypassResp := decodeBody[struct {
		Device      model.DeviceSummary `json:"device"`
		BypassUntil int64               `json:"bypass_until"`
	}](t, body)
	nowUnix := time.Now().Unix()
	if bypassResp.BypassUntil < nowUnix+1790 || bypassResp.BypassUntil > nowUnix+1810 {
		t.Errorf("bypass_until = %d, want ~now+1800", bypassResp.BypassUntil)
	}
	if !bypassResp.Device.ActiveBypass || bypassResp.Device.BypassRemainingS <= 0 {
		t.Errorf("bypass summary = %+v", bypassResp.Device)
	}
	for _, bad := range []int{0, -5, 1441} {
		status, body = e.json(http.MethodPost, "/api/devices/"+tv.ID+"/bypass", map[string]any{"minutes": bad}, nil)
		if status != http.StatusBadRequest || errCode(t, body) != "invalid_minutes" {
			t.Errorf("bypass minutes=%d = %d %s", bad, status, body)
		}
	}
	status, body = e.json(http.MethodPost, "/api/devices/missing/bypass", map[string]any{"minutes": 5}, nil)
	if status != http.StatusNotFound {
		t.Fatalf("bypass missing device = %d %s", status, body)
	}
	status, body = e.json(http.MethodDelete, "/api/devices/"+tv.ID+"/bypass", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("clear bypass = %d %s", status, body)
	}
	if got := decodeBody[struct {
		Device model.DeviceSummary `json:"device"`
	}](t, body).Device; got.ActiveBypass || got.BypassUntil != 0 {
		t.Fatalf("bypass not cleared: %+v", got)
	}

	// ---- overrides ----
	status, body = e.json(http.MethodGet, "/api/devices/"+tv.ID+"/overrides", nil, nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"overrides":[]`) {
		t.Fatalf("empty overrides = %d %s", status, body)
	}
	status, body = e.json(http.MethodPost, "/api/devices/"+tv.ID+"/overrides", map[string]string{"domain": "Video.Example.COM.", "action": "allow"}, nil)
	if status != http.StatusOK {
		t.Fatalf("add override = %d %s", status, body)
	}
	ovs := decodeBody[struct {
		Overrides []model.DomainOverride `json:"overrides"`
	}](t, body).Overrides
	if len(ovs) != 1 || ovs[0].Domain != "video.example.com" || ovs[0].Action != "allow" || ovs[0].DeviceID != tv.ID {
		t.Fatalf("overrides after add = %+v", ovs)
	}
	// Wildcard prefix and block action upsert the same normalized domain.
	status, body = e.json(http.MethodPost, "/api/devices/"+tv.ID+"/overrides", map[string]string{"domain": "*.video.example.com", "action": "block"}, nil)
	ovs = decodeBody[struct {
		Overrides []model.DomainOverride `json:"overrides"`
	}](t, body).Overrides
	if status != http.StatusOK || len(ovs) != 1 || ovs[0].Action != "block" {
		t.Fatalf("override upsert = %d %s", status, body)
	}
	status, body = e.json(http.MethodPost, "/api/devices/"+tv.ID+"/overrides", map[string]string{"domain": "ok.example.com", "action": "deny"}, nil)
	if status != http.StatusBadRequest || errCode(t, body) != "invalid_action" {
		t.Fatalf("invalid override action = %d %s", status, body)
	}
	for _, bad := range []string{"", "bad domain.com", "http://x.com/a", "a..b.com"} {
		status, body = e.json(http.MethodPost, "/api/devices/"+tv.ID+"/overrides", map[string]string{"domain": bad, "action": "allow"}, nil)
		if status != http.StatusBadRequest {
			t.Errorf("override domain %q = %d %s", bad, status, body)
		}
	}
	status, body = e.json(http.MethodDelete, "/api/devices/"+tv.ID+"/overrides/video.example.com", nil, nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"overrides":[]`) {
		t.Fatalf("delete override = %d %s", status, body)
	}

	// ---- merge ----
	extra := seedDevice(t, e.store, model.DiscoveryObservation{
		MAC: "aa:bb:cc:aa:bb:cc", IP: "192.168.1.99", Hostname: "random-mac", PolicyClass: model.ClassD, LastSeen: now.Unix(),
	})
	status, body = e.json(http.MethodPost, "/api/devices/"+cam.ID+"/merge", map[string]string{"secondary_id": extra.ID}, nil)
	if status != http.StatusOK {
		t.Fatalf("merge = %d %s", status, body)
	}
	if code := errCodeOrOK(t, body); code != "ok" {
		t.Fatalf("merge body = %s", body)
	}
	status, _ = e.json(http.MethodGet, "/api/devices/"+extra.ID, nil, nil)
	if status != http.StatusNotFound {
		t.Fatalf("merged device still present: %d", status)
	}
	status, body = e.json(http.MethodGet, "/api/devices/"+cam.ID, nil, nil)
	if status != http.StatusOK {
		t.Fatalf("cam after merge = %d", status)
	}
	camDetail = decodeBody[model.DeviceDetail](t, body)
	joined := strings.Join(camDetail.MACs, ",")
	if !strings.Contains(joined, "aa:bb:cc:aa:bb:cc") || !strings.Contains(joined, "aa:bb:cc:00:00:02") {
		t.Errorf("macs after merge = %v", camDetail.MACs)
	}
	status, body = e.json(http.MethodPost, "/api/devices/"+cam.ID+"/merge", map[string]string{"secondary_id": cam.ID}, nil)
	if status != http.StatusBadRequest {
		t.Fatalf("self merge = %d %s", status, body)
	}
	status, body = e.json(http.MethodPost, "/api/devices/"+cam.ID+"/merge", map[string]string{"secondary_id": "missing"}, nil)
	if status != http.StatusNotFound {
		t.Fatalf("merge missing = %d %s", status, body)
	}

	// ---- traffic endpoints ----
	status, body = e.json(http.MethodGet, "/api/devices/"+tv.ID+"/traffic?hours=24", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("device traffic = %d %s", status, body)
	}
	traffic := decodeBody[struct {
		DeviceID string               `json:"device_id"`
		Hours    int                  `json:"hours"`
		Points   []model.TrafficPoint `json:"points"`
	}](t, body)
	if traffic.DeviceID != tv.ID || traffic.Hours != 24 || len(traffic.Points) != 2 {
		t.Fatalf("device traffic = %+v", traffic)
	}
	if traffic.Points[0].TS > traffic.Points[1].TS {
		t.Errorf("points not sorted ascending: %+v", traffic.Points)
	}
	status, body = e.json(http.MethodGet, "/api/traffic?device_id="+tv.ID+"&hours=1", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("traffic = %d %s", status, body)
	}
	if pts := decodeBody[struct {
		Points []model.TrafficPoint `json:"points"`
	}](t, body).Points; len(pts) != 1 || pts[0].BytesOut != 1200 || pts[0].BytesIn != 5300 {
		t.Fatalf("1h traffic points = %+v", pts)
	}
	status, body = e.json(http.MethodGet, "/api/traffic", nil, nil)
	if status != http.StatusBadRequest {
		t.Fatalf("traffic missing device = %d %s", status, body)
	}
	status, body = e.json(http.MethodGet, "/api/devices/"+tv.ID+"/traffic?hours=0", nil, nil)
	if status != http.StatusBadRequest {
		t.Fatalf("traffic hours=0 = %d %s", status, body)
	}
	status, body = e.json(http.MethodGet, "/api/devices/"+tv.ID+"/traffic?hours=999", nil, nil)
	if status != http.StatusBadRequest {
		t.Fatalf("traffic hours=999 = %d %s", status, body)
	}
	status, body = e.json(http.MethodGet, "/api/traffic?device_id=missing", nil, nil)
	if status != http.StatusNotFound {
		t.Fatalf("traffic unknown device = %d %s", status, body)
	}
}

// errCodeOrOK returns "ok" when the JSON body has "ok":true, else decodes the
// error code.
func errCodeOrOK(t *testing.T, body []byte) string {
	t.Helper()
	var ok struct {
		OK   bool   `json:"ok"`
		Code string `json:"error"`
	}
	if err := json.Unmarshal(body, &ok); err != nil {
		t.Fatalf("decode body: %v (%s)", err, body)
	}
	if ok.OK {
		return "ok"
	}
	return ok.Code
}

func TestArpOptInGating(t *testing.T) {
	e := newTestEnv(t, func(d *Deps, _ *testEnv) {
		d.EnableARPIntercept = true
	})
	e.setup(testPassword)
	tv, cam := seedCommon(t, e.store)
	_ = tv
	// Class C with the global flag on succeeds.
	status, body := e.json(http.MethodPatch, "/api/devices/"+cam.ID+"/policy", map[string]any{"arp_intercept": true}, nil)
	if status != http.StatusOK {
		t.Fatalf("Class C arp enable = %d %s", status, body)
	}
	if dev := decodeBody[struct {
		Device model.Device `json:"device"`
	}](t, body).Device; !dev.ARPIntercept {
		t.Fatalf("arp_intercept not saved: %+v", dev)
	}
	// Class B is refused.
	status, body = e.json(http.MethodPatch, "/api/devices/"+tv.ID+"/policy", map[string]any{"arp_intercept": true}, nil)
	if status != http.StatusBadRequest || errCode(t, body) != "arp_requires_iot_class" {
		t.Fatalf("Class B arp enable = %d %s", status, body)
	}
	// Moving to Class C and enabling in one patch succeeds.
	status, body = e.json(http.MethodPatch, "/api/devices/"+tv.ID+"/policy", map[string]any{"arp_intercept": true, "policy_class": "C"}, nil)
	if status != http.StatusOK {
		t.Fatalf("Class C promotion with arp = %d %s", status, body)
	}
}

func TestAlertsReceiptAndOverview(t *testing.T) {
	info := defaultInfo()
	info["arp_intercept_enabled"] = true
	info["ebpf_error"] = "tc attach failed: test"
	e := newTestEnv(t, func(d *Deps, env *testEnv) {
		d.Info = func() map[string]any { return env.info }
	})
	e.info = info
	e.setup(testPassword)
	ctx := context.Background()
	now := time.Now()
	tv, cam := seedCommon(t, e.store)
	_ = cam

	// Seed alerts with mixed severities and read state.
	id1, err := e.store.InsertAlert(ctx, model.Alert{TS: now.Unix() - 300, DeviceID: tv.ID, AlertType: model.AlertNewDevice, Severity: "info", Title: "New device joined", PlainMessage: "A new device joined."})
	if err != nil {
		t.Fatal(err)
	}
	id2, err := e.store.InsertAlert(ctx, model.Alert{TS: now.Unix() - 200, DeviceID: tv.ID, AlertType: model.AlertExternalDNS, Severity: "warning", Title: "DNS bypass", PlainMessage: "Tried 8.8.8.8", Metadata: map[string]any{"channel": "dot"}})
	if err != nil {
		t.Fatal(err)
	}
	id3, err := e.store.InsertAlert(ctx, model.Alert{TS: now.Unix() - 100, AlertType: model.AlertLateralScan, Severity: "critical", Title: "Lateral scan", PlainMessage: "Scanned the LAN"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.MarkAlertRead(ctx, id1); err != nil {
		t.Fatal(err)
	}

	// ---- overview ----
	status, body := e.json(http.MethodGet, "/api/overview", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("overview = %d %s", status, body)
	}
	ov := decodeBody[model.Overview](t, body)
	if ov.TotalDevices != 2 || ov.ActiveDevices != 2 {
		t.Errorf("devices total=%d active=%d, want 2/2", ov.TotalDevices, ov.ActiveDevices)
	}
	if ov.TotalQueries24h != 5 || ov.BlockedQueries24h != 2 || ov.BypassedQueries24h != 1 {
		t.Errorf("dns overview = total %d blocked %d bypassed %d, want 5/2/1", ov.TotalQueries24h, ov.BlockedQueries24h, ov.BypassedQueries24h)
	}
	if ov.BytesSavedEst24h != 2*storage.EstimatedBytesPerBlockedRequest {
		t.Errorf("bytes saved estimate = %d", ov.BytesSavedEst24h)
	}
	if ov.BytesOut24h != 2000 || ov.BytesIn24h != 6900 {
		t.Errorf("traffic overview = out %d in %d", ov.BytesOut24h, ov.BytesIn24h)
	}
	if ov.UnreadAlerts != 2 {
		t.Errorf("unread alerts = %d, want 2", ov.UnreadAlerts)
	}
	if ov.Interface != "eth0" || ov.HostIP != "192.168.1.2" || ov.DNSAddr != "192.168.1.2:53" || !ov.EBPFActive || !ov.EBPFAttached {
		t.Errorf("runtime fields = %+v", ov)
	}
	if ov.EBPFError != "tc attach failed: test" || !ov.ARPIntercept || ov.UptimeSeconds != 123 {
		t.Errorf("runtime fields 2 = %+v", ov)
	}
	if ov.ByClass["B"] != 1 || ov.ByClass["C"] != 1 || ov.GeneratedAt == 0 {
		t.Errorf("by_class = %v generated=%d", ov.ByClass, ov.GeneratedAt)
	}

	// ---- alerts list & filters ----
	status, body = e.json(http.MethodGet, "/api/alerts", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("alerts = %d %s", status, body)
	}
	af := decodeBody[struct {
		Alerts []model.Alert `json:"alerts"`
		Total  int           `json:"total"`
		Unread int64         `json:"unread"`
		Limit  int           `json:"limit"`
		Offset int           `json:"offset"`
	}](t, body)
	if af.Total != 3 || af.Unread != 2 || af.Limit != 50 || len(af.Alerts) != 3 {
		t.Fatalf("alerts response = %+v", af)
	}
	if af.Alerts[0].ID != id3 || af.Alerts[2].ID != id1 || !af.Alerts[2].IsRead {
		t.Errorf("alerts order/state = %+v", af.Alerts)
	}
	// warning only
	status, body = e.json(http.MethodGet, "/api/alerts?severity=warning", nil, nil)
	af = decodeBody[typeofAlerts](t, body)
	if status != http.StatusOK || af.Total != 1 || af.Alerts[0].ID != id2 || af.Alerts[0].Metadata["channel"] != "dot" {
		t.Fatalf("warning alerts = %d %s", status, body)
	}
	// unread only
	status, body = e.json(http.MethodGet, "/api/alerts?unread=1", nil, nil)
	af = decodeBody[typeofAlerts](t, body)
	if status != http.StatusOK || af.Total != 2 {
		t.Fatalf("unread alerts = %d %s", status, body)
	}
	for _, a := range af.Alerts {
		if a.IsRead {
			t.Errorf("unread filter returned read alert %+v", a)
		}
	}
	// device filter + pagination
	status, body = e.json(http.MethodGet, "/api/alerts?device_id="+tv.ID+"&limit=1&offset=1", nil, nil)
	af = decodeBody[typeofAlerts](t, body)
	if status != http.StatusOK || af.Total != 2 || len(af.Alerts) != 1 || af.Alerts[0].ID != id1 || af.Limit != 1 || af.Offset != 1 {
		t.Fatalf("filtered/paged alerts = %d %s", status, body)
	}
	// limit clamps
	status, body = e.json(http.MethodGet, "/api/alerts?limit=9999", nil, nil)
	if got := decodeBody[typeofAlerts](t, body); status != http.StatusOK || got.Limit != 200 {
		t.Fatalf("limit clamp = %d %s", status, body)
	}
	status, body = e.json(http.MethodGet, "/api/alerts?severity=urgent", nil, nil)
	if status != http.StatusBadRequest || errCode(t, body) != "invalid_severity" {
		t.Fatalf("bad severity = %d %s", status, body)
	}

	// ---- mark read ----
	status, body = e.json(http.MethodPost, "/api/alerts/"+strconv.FormatInt(id2, 10)+"/read", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("mark read = %d %s", status, body)
	}
	if got := decodeBody[struct {
		OK     bool  `json:"ok"`
		Unread int64 `json:"unread"`
	}](t, body); !got.OK || got.Unread != 1 {
		t.Fatalf("mark read body = %s", body)
	}
	status, body = e.json(http.MethodPost, "/api/alerts/999999/read", nil, nil)
	if status != http.StatusNotFound {
		t.Fatalf("mark unknown read = %d %s", status, body)
	}
	status, body = e.json(http.MethodPost, "/api/alerts/notanumber/read", nil, nil)
	if status != http.StatusBadRequest {
		t.Fatalf("mark bad id = %d %s", status, body)
	}
	status, body = e.json(http.MethodPost, "/api/alerts/read-all", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("read all = %d %s", status, body)
	}
	if got := decodeBody[struct {
		Updated int64 `json:"updated"`
		Unread  int64 `json:"unread"`
	}](t, body); got.Updated != 1 || got.Unread != 0 {
		t.Fatalf("read all body = %s", body)
	}

	// ---- receipt ----
	status, body = e.json(http.MethodGet, "/api/receipt", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("receipt = %d %s", status, body)
	}
	rec := decodeBody[receiptResponse](t, body)
	if rec.BlockedTotal != 2 || rec.AllowedTotal != 2 || rec.BypassedTotal != 1 {
		t.Errorf("receipt totals = blocked %d allowed %d bypassed %d", rec.BlockedTotal, rec.AllowedTotal, rec.BypassedTotal)
	}
	if rec.BytesSavedEstimate != 2*storage.EstimatedBytesPerBlockedRequest || rec.EstimateAssumption != storage.EstimatedBytesPerBlockedRequest {
		t.Errorf("receipt estimate = %d assumption=%d", rec.BytesSavedEstimate, rec.EstimateAssumption)
	}
	if rec.BlockedByCategory["telemetry"] != 1 || rec.BlockedByCategory["ads"] != 1 {
		t.Errorf("receipt categories = %v", rec.BlockedByCategory)
	}
	if len(rec.TopBlockedDomains) != 2 || rec.ActiveDevices != 2 || len(rec.PerDevice) != 2 || len(rec.PerClass) != 2 {
		t.Errorf("receipt breakdown = domains %v devices %d classes %d", rec.TopBlockedDomains, len(rec.PerDevice), len(rec.PerClass))
	}
	if !strings.Contains(rec.AssumptionText, "estimate") || !strings.Contains(rec.AssumptionText, "rough") {
		t.Errorf("assumption text = %q", rec.AssumptionText)
	}
	if rec.WindowEnd-rec.WindowStart != 7*86400 {
		t.Errorf("receipt window = %d..%d", rec.WindowStart, rec.WindowEnd)
	}
	// The receipt must equal the storage computation (no API-side fudging).
	direct, err := e.store.WeeklyReceipt(ctx, rec.GeneratedAt)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(direct.BlockedTotal, rec.BlockedTotal) || direct.BytesSavedEstimate != rec.BytesSavedEstimate ||
		!reflect.DeepEqual(direct.BlockedByCategory, rec.BlockedByCategory) {
		t.Errorf("receipt differs from storage: api=%+v storage=%+v", rec.Receipt, direct)
	}
	// Overview unread dropped to 0 after read-all.
	status, body = e.json(http.MethodGet, "/api/overview", nil, nil)
	if ov2 := decodeBody[model.Overview](t, body); status != http.StatusOK || ov2.UnreadAlerts != 0 {
		t.Fatalf("overview after read-all = %d %s", status, body)
	}
	_ = policy.BundleSchemaVersion
}

type typeofAlerts = struct {
	Alerts []model.Alert `json:"alerts"`
	Total  int           `json:"total"`
	Unread int64         `json:"unread"`
	Limit  int           `json:"limit"`
	Offset int           `json:"offset"`
}
