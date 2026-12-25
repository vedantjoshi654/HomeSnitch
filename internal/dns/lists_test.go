package dns

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

const testHostsList = `# fixture hosts
0.0.0.0 ads.fixture.test
0.0.0.0 tracker.fixture.test
`

const testDomainsList = `# fixture domains
*.wild.fixture.test
||adblock.fixture.test^
`

func TestListManagerFetchCacheAndOfflineReload(t *testing.T) {
	var hostsHits, domainsHits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/hosts":
			hostsHits.Add(1)
			_, _ = w.Write([]byte(testHostsList))
		case "/domains":
			domainsHits.Add(1)
			_, _ = w.Write([]byte(testDomainsList))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sources := []Source{
		{Name: "fixture hosts", URL: srv.URL + "/hosts", Category: "ads", Format: FormatHosts},
		{Name: "fixture/domains", URL: srv.URL + "/domains", Category: "tracking", Format: FormatDomains},
	}
	dir := t.TempDir()
	m := NewListManager(dir, sources, true, srv.Client(), nil)
	// Before any fetch, only builtins exist.
	m.LoadCached()
	if got := m.Rules().Count(); got != len(BuiltinTelemetryRules()) {
		t.Fatalf("initial rule count = %d, want builtin %d", got, len(BuiltinTelemetryRules()))
	}
	if _, ok := m.Rules().Match("ads.fixture.test"); ok {
		t.Fatal("fixture rule present before fetch")
	}

	if err := m.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if hostsHits.Load() != 1 || domainsHits.Load() != 1 {
		t.Fatalf("hits = %d/%d, want 1/1", hostsHits.Load(), domainsHits.Load())
	}
	if cat, ok := m.Rules().Match("ads.fixture.test"); !ok || cat != "ads" {
		t.Fatalf("ads.fixture.test = %q %v", cat, ok)
	}
	if cat, ok := m.Rules().Match("x.wild.fixture.test"); !ok || cat != "tracking" {
		t.Fatalf("x.wild.fixture.test = %q %v", cat, ok)
	}
	if cat, ok := m.Rules().Match("api.google-analytics.com"); !ok || cat != "telemetry" {
		t.Fatalf("builtin telemetry missing after refresh: %q %v", cat, ok)
	}
	// Cache files are named with sanitized source names.
	for _, name := range []string{"fixture_hosts.txt", "fixture_domains.txt"} {
		if _, err := os.Stat(filepath.Join(dir, "lists", name)); err != nil {
			t.Errorf("cache file %s missing: %v", name, err)
		}
	}
	st := m.Status()
	if !st.FetchEnabled || st.Rules <= 4 || st.LastRefresh == 0 {
		t.Fatalf("status = %+v", st)
	}
	if len(st.Sources) != 2 || !st.Sources[0].Cached || st.Sources[0].Rules != 2 {
		t.Fatalf("source status = %+v", st.Sources)
	}

	// New manager, downloads disabled: loads cached files only.
	offline := NewListManager(dir, sources, false, nil, nil)
	offline.LoadCached()
	if cat, ok := offline.Rules().Match("adblock.fixture.test"); !ok || cat != "tracking" {
		t.Fatalf("offline cached match = %q %v", cat, ok)
	}
	if err := offline.Refresh(context.Background()); !errors.Is(err, ErrFetchDisabled) {
		t.Fatalf("offline Refresh err = %v, want ErrFetchDisabled", err)
	}
	if hostsHits.Load() != 1 {
		t.Fatal("offline manager performed a network fetch")
	}
}

func TestListManagerKeepsCacheWhenFetchFails(t *testing.T) {
	var fail atomic.Bool
	var body atomic.Value
	body.Store(testHostsList)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			http.Error(w, "upstream unavailable", http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	defer srv.Close()
	dir := t.TempDir()
	src := []Source{{Name: "fixture", URL: srv.URL, Category: "ads", Format: FormatHosts}}
	m := NewListManager(dir, src, true, srv.Client(), nil)
	m.LoadCached()
	if err := m.Refresh(context.Background()); err != nil {
		t.Fatalf("first refresh: %v", err)
	}
	fail.Store(true)
	err := m.Refresh(context.Background())
	if err == nil || !strings.Contains(err.Error(), "HTTP 502") {
		t.Fatalf("refresh with failing source = %v, want HTTP 502 error", err)
	}
	// Old cached rules must still be active.
	if cat, ok := m.Rules().Match("ads.fixture.test"); !ok || cat != "ads" {
		t.Fatalf("cache lost after failed refresh: %q %v", cat, ok)
	}
	st := m.Status()
	if len(st.Sources) != 1 || st.Sources[0].Error == "" || !st.Sources[0].Cached {
		t.Fatalf("status after failure = %+v", st.Sources)
	}
	// A source that returns an empty list must not wipe the cache.
	fail.Store(false)
	body.Store("# nothing here\n")
	if err := m.Refresh(context.Background()); err == nil {
		t.Fatal("expected error for empty list")
	}
	if cat, ok := m.Rules().Match("ads.fixture.test"); !ok || cat != "ads" {
		t.Fatalf("cache wiped by empty download: %q %v", cat, ok)
	}
}

func TestParseRulesRejectsGarbage(t *testing.T) {
	b := newRuleBuilder()
	if n := parseRules([]byte("<html><body>502 Bad Gateway</body></html>"), FormatDomains, "ads", b); n != 0 {
		// HTML tags contain characters outside the allowed set, so nothing is accepted.
		t.Fatalf("accepted %d rules from HTML", n)
	}
	if b.build().Count() != 0 {
		t.Fatal("garbage produced rules")
	}
}
