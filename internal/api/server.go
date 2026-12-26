// Package api serves HomeSnitch's REST API, WebSocket event feed, and the
// embedded React PWA. All state lives in the SQLite store; the package never
// fabricates devices, DNS rows, or traffic.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/homesnitch/homesnitch/internal/dns"
	"github.com/homesnitch/homesnitch/internal/model"
	"github.com/homesnitch/homesnitch/internal/policy"
	"github.com/homesnitch/homesnitch/internal/storage"
)

// Notifier is the optional alert delivery channel (Telegram).
type Notifier interface {
	Enabled() bool
	ChatID() string
	Note() string
	Send(ctx context.Context, text string) error
}

// Deps supplies the daemon-owned dependencies an API server needs.
type Deps struct {
	Store    *storage.Store
	Policy   *policy.Engine
	DNS      *dns.Server
	Notifier Notifier
	Version  string
	Logger   *log.Logger
	// Info returns read-only runtime details (interface, host IP, eBPF state,
	// DNS address, uptime). It is called on each overview/settings request.
	Info func() map[string]any
	// OnConfigChanged is invoked after any mutation that affects device
	// policy, overrides, schedules, playbooks, or bundles. The daemon uses it
	// to invalidate DNS caches and push effective flags to the datapath.
	OnConfigChanged    func(ctx context.Context)
	EnableARPIntercept bool
	Now                func() time.Time
}

// Server is the HTTP API + embedded PWA handler.
type Server struct {
	deps     Deps
	router   chi.Router
	sessions *sessionManager
	limiter  *loginLimiter
	hub      *Hub
	static   *staticHandler
	setupMu  sync.Mutex
	log      *log.Logger
	nowFn    func() time.Time

	refreshMu      sync.Mutex
	refreshRunning bool
}

// New constructs the API server and its WebSocket hub.
func New(deps Deps) *Server {
	if deps.Logger == nil {
		deps.Logger = log.New(io.Discard, "", 0)
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
	s := &Server{
		deps:     deps,
		sessions: newSessionManager(sessionTTL),
		limiter:  newLoginLimiter(),
		static:   newStaticHandler(),
		log:      deps.Logger,
		nowFn:    deps.Now,
	}
	s.hub = newHub(s)
	s.router = s.buildRouter()
	return s
}

// Handler returns the root HTTP handler (API + static PWA).
func (s *Server) Handler() http.Handler { return s.router }

// Close shuts down WebSocket clients and background hub goroutines. It is
// safe to call more than once.
func (s *Server) Close() {
	if s == nil {
		return
	}
	s.hub.close()
}

// PublishAlert broadcasts an alert to connected dashboards. It is safe to call
// on a nil server and before the hub starts.
func (s *Server) PublishAlert(a model.Alert) {
	if s == nil {
		return
	}
	s.hub.publish(model.WSEvent{Type: "alert", Payload: a, TS: s.now().Unix()})
}

// PublishTrafficTick broadcasts a 5-second live LAN throughput snapshot to
// connected dashboards and Android companions.
func (s *Server) PublishTrafficTick(t model.TrafficTick) {
	if s == nil || s.hub == nil {
		return
	}
	if t.TS == 0 {
		t.TS = s.now().Unix()
	}
	s.hub.publish(model.WSEvent{Type: "traffic_tick", Payload: t, TS: t.TS})
}

func (s *Server) now() time.Time {
	if s != nil && s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

func (s *Server) buildRouter() chi.Router {
	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Use(s.securityHeaders)

	registerRoutes := func(ar chi.Router) {
		// Public endpoints (no setup or login required).
		ar.Get("/health", s.handleHealth)
		ar.Get("/session", s.handleSession)
		ar.Get("/auth/status", s.handleSession)
		ar.Post("/setup", s.handleSetup)
		ar.Post("/auth/setup", s.handleSetup)
		ar.Group(func(pr chi.Router) {
			pr.Use(s.requireSetup)
			pr.Post("/login", s.handleLogin)
			pr.Post("/auth/login", s.handleLogin)

			pr.Group(func(authed chi.Router) {
				authed.Use(s.requireAuth)

				authed.Post("/logout", s.handleLogout)
				authed.Post("/auth/logout", s.handleLogout)
				authed.Get("/overview", s.handleOverview)

				authed.Get("/devices", s.handleListDevices)
				authed.Get("/devices/{id}", s.handleGetDevice)
				authed.Patch("/devices/{id}/policy", s.handlePatchPolicy)
				authed.Post("/devices/{id}/bypass", s.handleSetBypass)
				authed.Delete("/devices/{id}/bypass", s.handleClearBypass)
				authed.Get("/devices/{id}/bypass-domains", s.handleBypassDomains)
				authed.Post("/devices/{id}/merge", s.handleMergeDevice)
				authed.Get("/devices/{id}/overrides", s.handleListOverrides)
				authed.Post("/devices/{id}/overrides", s.handleAddOverride)
				authed.Delete("/devices/{id}/overrides/{domain}", s.handleDeleteOverride)
				authed.Get("/devices/{id}/traffic", s.handleDeviceTraffic)
				authed.Get("/traffic", s.handleTraffic)

				authed.Get("/alerts", s.handleListAlerts)
				authed.Post("/alerts/read-all", s.handleReadAllAlerts)
				authed.Post("/alerts/{id}/read", s.handleReadAlert)

				authed.Get("/receipt", s.handleReceipt)
				authed.Get("/receipt/weekly", s.handleReceipt)

				authed.Get("/schedules", s.handleListSchedules)
				authed.Post("/schedules", s.handleCreateSchedule)
				authed.Put("/schedules/{id}", s.handleUpdateSchedule)
				authed.Delete("/schedules/{id}", s.handleDeleteSchedule)

				authed.Get("/playbooks", s.handleGetPlaybooks)
				authed.Put("/playbooks/{class}", s.handleSetPlaybook)

				authed.Get("/settings", s.handleGetSettings)
				authed.Get("/lists", s.handleGetLists)
				authed.Get("/blocklist", s.handleBlocklistSearch)
				authed.Post("/android/sync", s.handleAndroidSync)
				authed.Get("/android/sync", s.handleListAndroidSyncs)

				authed.Get("/ws", s.handleWS)

				// Session-only administration endpoints.
				authed.Group(func(admin chi.Router) {
					admin.Use(s.requireSession)
					admin.Get("/tokens", s.handleListTokens)
					admin.Post("/tokens", s.handleCreateToken)
					admin.Delete("/tokens/{id}", s.handleRevokeToken)
					admin.Get("/bundle/export", s.handleExportBundle)
					admin.Post("/bundle/import", s.handleImportBundle)
					admin.Get("/config/bundle", s.handleExportBundle)
					admin.Post("/config/bundle", s.handleImportBundle)
					admin.Post("/settings/telegram/test", s.handleTelegramTest)
					admin.Post("/lists/refresh", s.handleRefreshLists)
				})
			})
		})
	}
	r.Route("/api", registerRoutes)
	r.Route("/api/v1", registerRoutes)

	// Anything else is served by the embedded SPA (or a JSON 404 for /api/*).
	r.NotFound(s.static.serve)
	r.MethodNotAllowed(s.handleMethodNotAllowed)
	return r
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Content-Security-Policy",
			"default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; "+
				"script-src 'self'; connect-src 'self' ws: wss:; font-src 'self' data:; "+
				"object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleMethodNotAllowed(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "That HTTP method is not supported for this endpoint.")
		return
	}
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

// ---------- middleware ----------

type ctxKey int

const principalKey ctxKey = iota

func principalFrom(ctx context.Context) *principal {
	p, _ := ctx.Value(principalKey).(*principal)
	return p
}

// passwordIsSet reports whether the owner has completed first-run setup.
func (s *Server) passwordIsSet(ctx context.Context) bool {
	_, err := s.deps.Store.GetConfig(ctx, passwordConfigKey)
	return err == nil
}

// requireSetup blocks every protected API call with 428 until an admin
// password exists.
func (s *Server) requireSetup(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.passwordIsSet(r.Context()) {
			writeError(w, http.StatusPreconditionRequired, "setup_required",
				"HomeSnitch has no admin password yet. Complete setup first.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// checkAuth resolves a bearer token or session cookie. When enforceCSRF is
// true, cookie-authenticated mutating requests must send X-CSRF-Token.
func (s *Server) checkAuth(r *http.Request, now time.Time, enforceCSRF bool) (*principal, authFailure) {
	if h := r.Header.Get("Authorization"); h != "" {
		if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
			token := strings.TrimSpace(h[7:])
			if token == "" {
				return nil, authInvalidToken
			}
			tok, err := s.deps.Store.APITokenByHash(r.Context(), hashToken(token))
			if err != nil {
				return nil, authInvalidToken
			}
			_ = s.deps.Store.TouchAPIToken(r.Context(), tok.ID, now.Unix())
			return &principal{method: "token", tokenID: tok.ID, name: tok.Name}, authOK
		}
		return nil, authInvalidToken
	}
	c, err := r.Cookie(cookieName)
	if err != nil || c.Value == "" {
		return nil, authMissing
	}
	sess, ok := s.sessions.get(c.Value, now)
	if !ok {
		return nil, authInvalidSession
	}
	if enforceCSRF && isMutating(r.Method) {
		if !constantTimeEqual(r.Header.Get(csrfHeader), sess.csrf) {
			return nil, authCSRF
		}
	}
	return &principal{method: "session", sessionID: c.Value, csrf: sess.csrf, name: "admin"}, authOK
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, fail := s.checkAuth(r, s.now(), true)
		if fail != authOK {
			switch fail {
			case authCSRF:
				writeError(w, http.StatusForbidden, "csrf_failed",
					"Missing or invalid X-CSRF-Token header for this change.")
			case authInvalidToken:
				writeError(w, http.StatusUnauthorized, "invalid_token", "The API token is invalid or has been revoked.")
			default:
				writeError(w, http.StatusUnauthorized, "unauthorized", "Sign in to continue.")
			}
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey, p)))
	})
}

// requireSession rejects bearer-token callers for admin-only endpoints.
func (s *Server) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := principalFrom(r.Context())
		if p == nil || p.method != "session" {
			writeError(w, http.StatusForbidden, "session_required",
				"This action requires an admin browser session; API tokens cannot perform it.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ---------- response helpers ----------

type errorBody struct {
	Error      string `json:"error"`
	Message    string `json:"message"`
	RetryAfter int    `json:"retry_after,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if v == nil {
		return
	}
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, errorBody{Error: code, Message: msg})
}

func writeInternal(w http.ResponseWriter, s *Server, r *http.Request, err error) {
	if r.Context().Err() != nil {
		return
	}
	s.log.Printf("api: %s %s: %v", r.Method, r.URL.Path, err)
	writeError(w, http.StatusInternalServerError, "internal_error", "Something went wrong on the daemon. Check the daemon log.")
}

// decodeJSON reads a size-limited JSON request body into dst.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if ct := r.Header.Get("Content-Type"); ct != "" {
		if i := strings.IndexByte(ct, ';'); i >= 0 {
			ct = ct[:i]
		}
		ct = strings.TrimSpace(strings.ToLower(ct))
		if ct != "application/json" && ct != "text/json" {
			return fmt.Errorf("expected Content-Type application/json, got %q", ct)
		}
	}
	body := http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(body)
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return errors.New("request body is empty")
		}
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return fmt.Errorf("request body exceeds %d bytes", mbe.Limit)
		}
		return fmt.Errorf("invalid JSON body: %v", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}

// defaultOverview derives the overview from storage and the runtime info map.
func (s *Server) defaultOverview(ctx context.Context) (model.Overview, error) {
	now := s.now().Unix()
	ov := model.Overview{GeneratedAt: now, ByClass: map[string]int{}}
	summaries, err := s.deps.Store.ListDeviceSummaries(ctx, now)
	if err != nil {
		return ov, err
	}
	for _, d := range summaries {
		ov.TotalDevices++
		if now-d.LastSeen <= 900 {
			ov.ActiveDevices++
		}
		if d.ActiveBypass {
			ov.ActiveBypasses++
		}
		ov.ByClass[string(d.PolicyClass)]++
	}
	allowed, blocked, bypassed, err := s.deps.Store.DNSActionCounts(ctx, now-86400)
	if err != nil {
		return ov, err
	}
	ov.TotalQueries24h = allowed + blocked + bypassed
	ov.BlockedQueries24h = blocked
	ov.BypassedQueries24h = bypassed
	ov.BytesSavedEst24h = blocked * storage.EstimatedBytesPerBlockedRequest
	if ov.BytesOut24h, ov.BytesIn24h, err = s.deps.Store.TrafficTotals(ctx, now-86400); err != nil {
		return ov, err
	}
	if ov.UnreadAlerts, err = s.deps.Store.UnreadAlertCount(ctx); err != nil {
		return ov, err
	}
	if s.deps.Info != nil {
		info := s.deps.Info()
		ov.Interface = asString(info["interface"])
		ov.HostIP = asString(info["host_ip"])
		ov.DNSAddr = asString(info["dns_addr"])
		ov.EBPFActive = asBool(info["ebpf_active"])
		ov.EBPFAttached = asBool(info["ebpf_attached"])
		ov.EBPFError = asString(info["ebpf_error"])
		ov.DatapathMode = asString(info["datapath_mode"])
		ov.ARPIntercept = asBool(info["arp_intercept_enabled"])
		ov.UptimeSeconds = asInt64(info["uptime_seconds"])
	} else {
		ov.ARPIntercept = s.deps.EnableARPIntercept
	}
	return ov, nil
}

func asString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func asBool(v any) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	return false
}

func asInt64(v any) int64 {
	switch n := v.(type) {
	case int:
		return int64(n)
	case int64:
		return n
	case int32:
		return int64(n)
	case float64:
		return int64(n)
	}
	return 0
}

// clientURL reconstructs the origin the dashboard was loaded from, used for
// QR pairing payloads.
func clientURL(r *http.Request) string {
	scheme := "http"
	if isHTTPS(r) {
		scheme = "https"
	}
	host := r.Host
	if host == "" {
		host = "localhost:8080"
	}
	return scheme + "://" + host
}

// remoteHost returns just the host portion of r.Host for LAN URL hints.
func remoteHost(r *http.Request) string {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}
