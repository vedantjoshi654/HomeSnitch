package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/homesnitch/homesnitch/internal/storage"
)

type sessionResponse struct {
	SetupRequired bool   `json:"setup_required"`
	Authenticated bool   `json:"authenticated"`
	Method        string `json:"method,omitempty"`
	Name          string `json:"name,omitempty"`
	CSRFToken     string `json:"csrf_token,omitempty"`
	Version       string `json:"version"`
	Now           int64  `json:"now"`
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"version":        s.deps.Version,
		"setup_required": !s.passwordIsSet(r.Context()),
		"time":           now.Unix(),
	})
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	resp := sessionResponse{
		SetupRequired: !s.passwordIsSet(r.Context()),
		Version:       s.deps.Version,
		Now:           now.Unix(),
	}
	if !resp.SetupRequired {
		if p, fail := s.checkAuth(r, now, false); fail == authOK {
			resp.Authenticated = true
			resp.Method = p.method
			resp.Name = p.name
			resp.CSRFToken = p.csrf
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if err := validatePassword(req.Password); err != nil {
		writeError(w, http.StatusBadRequest, "weak_password", err.Error())
		return
	}
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	if s.passwordIsSet(ctx) {
		writeError(w, http.StatusConflict, "already_setup", "HomeSnitch is already set up. Sign in instead.")
		return
	}
	hash, err := hashPassword(req.Password)
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	now := s.now()
	if err := s.deps.Store.SetConfig(ctx, passwordConfigKey, hash); err != nil {
		writeInternal(w, s, r, err)
		return
	}
	if err := s.deps.Store.SetConfig(ctx, passwordSetAtKey, strconv.FormatInt(now.Unix(), 10)); err != nil {
		writeInternal(w, s, r, err)
		return
	}
	id, csrf, expires, err := s.sessions.create(now)
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	s.setSessionCookie(w, r, id, expires)
	s.log.Printf("api: admin password configured; first session created")
	writeJSON(w, http.StatusCreated, sessionResponse{
		Authenticated: true,
		Method:        "session",
		Name:          "admin",
		CSRFToken:     csrf,
		Version:       s.deps.Version,
		Now:           now.Unix(),
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.now()
	ip := clientIP(r)
	if ok, retry := s.limiter.allowed(ip, now); !ok {
		secs := int(retry.Seconds()) + 1
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeJSON(w, http.StatusTooManyRequests, errorBody{
			Error:      "rate_limited",
			Message:    "Too many failed sign-in attempts. Wait a minute and try again.",
			RetryAfter: secs,
		})
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	hash, err := s.deps.Store.GetConfig(ctx, passwordConfigKey)
	if errors.Is(err, storage.ErrNotFound) {
		writeError(w, http.StatusPreconditionRequired, "setup_required", "HomeSnitch has no admin password yet. Complete setup first.")
		return
	}
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	if !checkPassword(hash, req.Password) {
		s.limiter.fail(ip, now)
		s.log.Printf("api: failed sign-in from %s", ip)
		writeError(w, http.StatusUnauthorized, "invalid_password", "Incorrect password.")
		return
	}
	s.limiter.succeed(ip)
	id, csrf, expires, err := s.sessions.create(now)
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	s.setSessionCookie(w, r, id, expires)
	writeJSON(w, http.StatusOK, sessionResponse{
		Authenticated: true,
		Method:        "session",
		Name:          "admin",
		CSRFToken:     csrf,
		Version:       s.deps.Version,
		Now:           now.Unix(),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil && strings.TrimSpace(c.Value) != "" {
		s.sessions.delete(c.Value)
	}
	s.clearSessionCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
