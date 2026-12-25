//go:build livefetch

package dns

import (
	"context"
	"testing"
	"time"
)

// TestLiveFetchRealLists downloads the production blocklist sources. It is an
// opt-in manual gate (`go test -tags livefetch -run TestLiveFetchRealLists
// ./internal/dns`) and is skipped in normal `go test ./...` runs.
func TestLiveFetchRealLists(t *testing.T) {
	dir := t.TempDir()
	m := NewListManager(dir, DefaultSources(), true, nil, nil)
	m.LoadCached()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	start := time.Now()
	if err := m.Refresh(ctx); err != nil {
		t.Fatalf("live Refresh: %v", err)
	}
	st := m.Status()
	t.Logf("live refresh in %s: rules=%d builtin=%d categories=%v", time.Since(start).Round(time.Millisecond), st.Rules, st.BuiltinRules, st.Categories)
	for _, s := range st.Sources {
		t.Logf("source %s category=%s rules=%d cached=%v last_success=%d error=%q", s.Name, s.Category, s.Rules, s.Cached, s.LastSuccess, s.Error)
	}
	if st.Rules < 50000 {
		t.Fatalf("suspiciously few rules after live refresh: %d", st.Rules)
	}
	if st.Categories["ads"] < 1000 || st.Categories["tracking"] < 1000 || st.Categories["telemetry"] == 0 {
		t.Fatalf("unexpected category counts: %v", st.Categories)
	}
	if len(st.Sources) != len(DefaultSources()) {
		t.Fatalf("source status count = %d", len(st.Sources))
	}
	for _, s := range st.Sources {
		if !s.Cached || s.Rules == 0 || s.Error != "" {
			t.Fatalf("source %s incomplete: %+v", s.Name, s)
		}
	}
	for _, d := range []string{"doubleclick.net", "www.googletagmanager.com", "app-measurement.com", "example.com"} {
		cat, ok := m.Rules().Match(d)
		t.Logf("match %-28s -> category=%q blocked=%v", d, cat, ok)
	}
	// The on-disk cache alone must reproduce a usable rule set.
	m2 := NewListManager(dir, DefaultSources(), false, nil, nil)
	m2.LoadCached()
	st2 := m2.Status()
	t.Logf("offline reload from cache: rules=%d categories=%v", st2.Rules, st2.Categories)
	if st2.Rules < st.Rules-5 {
		t.Fatalf("offline cached rule count %d far below live %d", st2.Rules, st.Rules)
	}
	if cat, ok := m2.Rules().Match("app-measurement.com"); !ok || cat != "telemetry" {
		t.Fatalf("offline cache missing builtin telemetry: %q %v", cat, ok)
	}
}
