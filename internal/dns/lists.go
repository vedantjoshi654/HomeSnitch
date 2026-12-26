package dns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrFetchDisabled is returned when a refresh is requested with downloads
// disabled (--no-list-fetch).
var ErrFetchDisabled = errors.New("blocklist downloads are disabled")

// ErrRefreshInProgress is returned when a second refresh is requested while
// one is already downloading lists.
var ErrRefreshInProgress = errors.New("a blocklist refresh is already in progress")

// SourceStatus describes the state of one blocklist source.
type SourceStatus struct {
	Name        string `json:"name"`
	Category    string `json:"category"`
	Rules       int    `json:"rules"`
	Cached      bool   `json:"cached"`
	LastSuccess int64  `json:"last_success"`
	LastAttempt int64  `json:"last_attempt"`
	Error       string `json:"error,omitempty"`
}

// ListStatus is a read-only snapshot of blocklist state for the API.
type ListStatus struct {
	Rules        int            `json:"rules"`
	BuiltinRules int            `json:"builtin_rules"`
	Categories   map[string]int `json:"categories"`
	Sources      []SourceStatus `json:"sources"`
	FetchEnabled bool           `json:"fetch_enabled"`
	LastRefresh  int64          `json:"last_refresh"`
	LastAttempt  int64          `json:"last_attempt"`
	LoadedAt     int64          `json:"loaded_at"`
	Refreshing   bool           `json:"refreshing"`
	Errors       []string       `json:"errors,omitempty"`
}

// ListManager downloads, caches, parses, and hot-swaps blocklists.
type ListManager struct {
	dir          string
	sources      []Source
	fetchEnabled bool
	client       *http.Client
	log          *log.Logger

	current atomic.Pointer[RuleSet]

	mu           sync.Mutex
	sourceStats  map[string]*SourceStatus
	lastRefresh  int64
	lastAttempt  int64
	lastErrors   []string
	refreshing   bool
	refreshStart time.Time
}

// NewListManager creates a manager. Cached list files live in
// <dataDir>/lists/<source>.txt.
func NewListManager(dataDir string, sources []Source, fetchEnabled bool, client *http.Client, logger *log.Logger) *ListManager {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	if client == nil {
		// Community lists are a few megabytes and some mirrors are slow; the
		// download runs in the background and keeps the previous cache intact.
		client = &http.Client{Timeout: 2 * time.Minute}
	}
	m := &ListManager{
		dir:          filepath.Join(dataDir, "lists"),
		sources:      append([]Source(nil), sources...),
		fetchEnabled: fetchEnabled,
		client:       client,
		log:          logger,
		sourceStats:  map[string]*SourceStatus{},
	}
	m.current.Store(EmptyRuleSet())
	return m
}

// cachePath returns the on-disk cache path for a source.
func (m *ListManager) cachePath(name string) string {
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		b.WriteString("source")
	}
	return filepath.Join(m.dir, b.String()+".txt")
}

func (m *ListManager) ensureSourceStats(s Source) *SourceStatus {
	st := m.sourceStats[s.Name]
	if st == nil {
		st = &SourceStatus{Name: s.Name, Category: s.Category}
		m.sourceStats[s.Name] = st
	}
	return st
}

// LoadCached rebuilds the active rule set from cached files plus the built-in
// telemetry seeds. It never touches the network and is safe to call at boot.
func (m *ListManager) LoadCached() *RuleSet {
	m.mu.Lock()
	defer m.mu.Unlock()
	rs, stats, lastSuccess := m.buildFromCacheLocked()
	m.current.Store(rs)
	for name, st := range stats {
		cur := m.sourceStats[name]
		if cur == nil {
			cur = &SourceStatus{Name: st.Name, Category: st.Category}
			m.sourceStats[name] = cur
		}
		cur.Category = st.Category
		cur.Cached = st.Cached
		cur.Rules = st.Rules
		if st.LastSuccess > 0 {
			cur.LastSuccess = st.LastSuccess
		}
	}
	if lastSuccess > m.lastRefresh {
		m.lastRefresh = lastSuccess
	}
	return rs
}

func (m *ListManager) buildFromCacheLocked() (*RuleSet, map[string]SourceStatus, int64) {
	b := newRuleBuilder()
	for _, d := range builtinTelemetry {
		b.add(d, "telemetry")
	}
	stats := make(map[string]SourceStatus, len(m.sources))
	var lastSuccess int64
	for _, s := range m.sources {
		st := SourceStatus{Name: s.Name, Category: s.Category}
		path := m.cachePath(s.Name)
		if info, err := os.Stat(path); err == nil {
			if data, err := os.ReadFile(path); err == nil {
				added := parseRules(data, s.Format, s.Category, b)
				st.Cached = true
				st.Rules = added
				st.LastSuccess = info.ModTime().Unix()
				if st.LastSuccess > lastSuccess {
					lastSuccess = st.LastSuccess
				}
			} else {
				st.Error = err.Error()
			}
		}
		stats[s.Name] = st
	}
	return b.build(), stats, lastSuccess
}

// Refresh downloads every source, validates that it parsed into rules, and
// atomically replaces its cache file. A failed source keeps its old cache. The
// active rule set is rebuilt from cache files after the pass.
func (m *ListManager) Refresh(ctx context.Context) error {
	if !m.fetchEnabled {
		return ErrFetchDisabled
	}
	m.mu.Lock()
	if m.refreshing {
		m.mu.Unlock()
		return ErrRefreshInProgress
	}
	m.refreshing = true
	m.refreshStart = time.Now()
	m.lastAttempt = time.Now().Unix()
	// Clear any previous attempt errors before starting a new pass.
	for _, s := range m.sources {
		st := m.ensureSourceStats(s)
		st.LastAttempt = m.lastAttempt
	}
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		m.refreshing = false
		m.mu.Unlock()
	}()

	if err := os.MkdirAll(m.dir, 0o750); err != nil {
		return fmt.Errorf("create lists dir: %w", err)
	}
	var errs []string
	anySuccess := false
	if ctx.Err() != nil {
		return ctx.Err()
	}
	for _, s := range m.sources {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err().Error())
			break
		}
		data, err := m.download(ctx, s)
		if err == nil {
			// Validate before touching the cache.
			var probe ruleBuilder = *newRuleBuilder()
			added := parseRules(data, s.Format, s.Category, &probe)
			if added == 0 {
				err = fmt.Errorf("downloaded list contained no usable domains (%d bytes)", len(data))
			} else {
				if werr := writeFileAtomic(m.cachePath(s.Name), data); werr != nil {
					err = fmt.Errorf("write cache: %w", werr)
				} else {
					m.mu.Lock()
					st := m.ensureSourceStats(s)
					st.Cached = true
					st.Rules = added
					st.LastSuccess = time.Now().Unix()
					st.Error = ""
					m.mu.Unlock()
					anySuccess = true
					m.log.Printf("blocklist %s refreshed: %d domains (%d bytes)", s.Name, added, len(data))
				}
			}
		}
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", s.Name, err))
			m.mu.Lock()
			st := m.ensureSourceStats(s)
			st.Error = err.Error()
			m.mu.Unlock()
			m.log.Printf("blocklist %s refresh failed (keeping cached copy if present): %v", s.Name, err)
		}
	}

	m.mu.Lock()
	rs, stats, _ := m.buildFromCacheLocked()
	m.current.Store(rs)
	for name, st := range stats {
		cur := m.ensureSourceStats(Source{Name: name, Category: st.Category})
		cur.Cached = st.Cached
		cur.Rules = st.Rules
		if st.LastSuccess > cur.LastSuccess {
			cur.LastSuccess = st.LastSuccess
		}
	}
	if anySuccess {
		m.lastRefresh = time.Now().Unix()
	}
	m.lastErrors = append([]string(nil), errs...)
	m.mu.Unlock()

	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (m *ListManager) download(ctx context.Context, s Source) ([]byte, error) {
	if s.URL == "" {
		return nil, errors.New("empty source URL")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "HomeSnitch/0.2 (+https://github.com/homesnitch/homesnitch)")
	req.Header.Set("Accept", "text/plain, */*")
	resp, err := m.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	const maxListBytes = 64 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxListBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxListBytes {
		return nil, fmt.Errorf("list exceeds %d bytes", maxListBytes)
	}
	if len(data) == 0 {
		return nil, errors.New("empty response")
	}
	return data, nil
}

// writeFileAtomic writes via a temp file and rename. On Windows os.Rename does
// not replace existing files, so fall back to remove+rename there.
func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		if rmErr := os.Remove(path); rmErr != nil && !os.IsNotExist(rmErr) {
			_ = os.Remove(tmp)
			return err
		}
		if err2 := os.Rename(tmp, path); err2 != nil {
			_ = os.Remove(tmp)
			return err2
		}
	}
	return nil
}

// Rules returns the current immutable rule set.
func (m *ListManager) Rules() *RuleSet {
	rs := m.current.Load()
	if rs == nil {
		return EmptyRuleSet()
	}
	return rs
}

// Status returns a snapshot for the API and UI.
func (m *ListManager) Status() ListStatus {
	rs := m.Rules()
	m.mu.Lock()
	defer m.mu.Unlock()
	out := ListStatus{
		Rules:        rs.Count(),
		BuiltinRules: len(builtinTelemetry),
		Categories:   rs.Categories(),
		FetchEnabled: m.fetchEnabled,
		LastRefresh:  m.lastRefresh,
		LastAttempt:  m.lastAttempt,
		LoadedAt:     rs.LoadedAt().Unix(),
		Refreshing:   m.refreshing,
		Errors:       append([]string(nil), m.lastErrors...),
	}
	names := make([]string, 0, len(m.sourceStats))
	for name := range m.sourceStats {
		names = append(names, name)
	}
	sort.Strings(names)
	// Keep configured source order first, then extras.
	seen := map[string]bool{}
	for _, s := range m.sources {
		if st := m.sourceStats[s.Name]; st != nil {
			out.Sources = append(out.Sources, *st)
			seen[s.Name] = true
		}
	}
	for _, name := range names {
		if !seen[name] {
			out.Sources = append(out.Sources, *m.sourceStats[name])
		}
	}
	return out
}

// FetchEnabled reports whether downloads are enabled.
func (m *ListManager) FetchEnabled() bool { return m.fetchEnabled }

// MarshalStatusJSON is a helper for persisting or tests.
func (m *ListManager) MarshalStatusJSON() ([]byte, error) { return json.Marshal(m.Status()) }
