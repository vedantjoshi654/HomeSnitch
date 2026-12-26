package api

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	cookieName        = "hs_session"
	csrfHeader        = "X-CSRF-Token"
	passwordConfigKey = "auth.password_hash"
	passwordSetAtKey  = "auth.password_set_at"
	bcryptCost        = 12
	tokenPrefix       = "hsn_"
	sessionTTL        = 7 * 24 * time.Hour

	minPasswordLen = 8
	maxPasswordLen = 72 // bcrypt input limit in bytes

	// Login rate limiting: after maxLoginFailures wrong passwords inside
	// loginWindow the client address is blocked for loginBlock.
	maxLoginFailures = 5
	loginWindow      = 5 * time.Minute
	loginBlock       = 1 * time.Minute
)

// ---------- password helpers ----------

// validatePassword enforces the minimum and maximum password lengths.
func validatePassword(pw string) error {
	if len([]byte(pw)) < minPasswordLen {
		return fmt.Errorf("password must be at least %d characters", minPasswordLen)
	}
	if len([]byte(pw)) > maxPasswordLen {
		return fmt.Errorf("password must be at most %d bytes", maxPasswordLen)
	}
	return nil
}

func hashPassword(pw string) (string, error) {
	if err := validatePassword(pw); err != nil {
		return "", err
	}
	b, err := bcrypt.GenerateFromPassword([]byte(pw), bcryptCost)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func checkPassword(hash, pw string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) == nil
}

// ---------- random values ----------

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func newAPIToken() (string, error) {
	h, err := randomHex(24)
	if err != nil {
		return "", err
	}
	return tokenPrefix + h, nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// ---------- sessions ----------

type sessionData struct {
	csrf    string
	created time.Time
	expires time.Time
}

type sessionManager struct {
	mu       sync.Mutex
	sessions map[string]sessionData
	ttl      time.Duration
}

func newSessionManager(ttl time.Duration) *sessionManager {
	return &sessionManager{sessions: map[string]sessionData{}, ttl: ttl}
}

func (m *sessionManager) create(now time.Time) (id, csrf string, expires time.Time, err error) {
	id, err = randomHex(32)
	if err != nil {
		return "", "", time.Time{}, err
	}
	csrf, err = randomHex(32)
	if err != nil {
		return "", "", time.Time{}, err
	}
	expires = now.Add(m.ttl)
	m.mu.Lock()
	for k, s := range m.sessions {
		if !now.Before(s.expires) {
			delete(m.sessions, k)
		}
	}
	m.sessions[id] = sessionData{csrf: csrf, created: now, expires: expires}
	m.mu.Unlock()
	return id, csrf, expires, nil
}

func (m *sessionManager) get(id string, now time.Time) (sessionData, bool) {
	if id == "" {
		return sessionData{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		return sessionData{}, false
	}
	if !now.Before(s.expires) {
		delete(m.sessions, id)
		return sessionData{}, false
	}
	return s, true
}

func (m *sessionManager) delete(id string) {
	if id == "" {
		return
	}
	m.mu.Lock()
	delete(m.sessions, id)
	m.mu.Unlock()
}

func (m *sessionManager) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sessions)
}

// ---------- login rate limiter ----------

type loginAttempts struct {
	failures     []time.Time
	blockedUntil time.Time
}

type loginLimiter struct {
	mu          sync.Mutex
	entries     map[string]*loginAttempts
	maxFailures int
	window      time.Duration
	block       time.Duration
}

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{
		entries:     map[string]*loginAttempts{},
		maxFailures: maxLoginFailures,
		window:      loginWindow,
		block:       loginBlock,
	}
}

func (l *loginLimiter) pruneLocked(e *loginAttempts, now time.Time) {
	cutoff := now.Add(-l.window)
	kept := e.failures[:0]
	for _, t := range e.failures {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	e.failures = kept
}

// allowed reports whether key may attempt a login now. When not allowed the
// duration until the next attempt is returned.
func (l *loginLimiter) allowed(key string, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[key]
	if !ok {
		return true, 0
	}
	if now.Before(e.blockedUntil) {
		return false, e.blockedUntil.Sub(now)
	}
	if !e.blockedUntil.IsZero() && !now.Before(e.blockedUntil) {
		// Block expired: start with a clean slate.
		e.blockedUntil = time.Time{}
		e.failures = nil
		return true, 0
	}
	l.pruneLocked(e, now)
	if len(e.failures) >= l.maxFailures {
		e.blockedUntil = now.Add(l.block)
		return false, l.block
	}
	return true, 0
}

func (l *loginLimiter) fail(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[key]
	if !ok {
		// Opportunistically drop stale entries so the map cannot grow forever.
		if len(l.entries) > 1024 {
			for k, v := range l.entries {
				if now.Sub(v.blockedUntil) > l.window && len(v.failures) == 0 {
					delete(l.entries, k)
				}
			}
		}
		e = &loginAttempts{}
		l.entries[key] = e
	}
	l.pruneLocked(e, now)
	e.failures = append(e.failures, now)
	if len(e.failures) >= l.maxFailures {
		e.blockedUntil = now.Add(l.block)
		e.failures = nil
	}
}

func (l *loginLimiter) succeed(key string) {
	l.mu.Lock()
	delete(l.entries, key)
	l.mu.Unlock()
}

// clientIP extracts the best-effort client address for rate limiting. It
// deliberately ignores X-Forwarded-For: on a LAN the daemon is reached
// directly and a spoofable header must not bypass the login limiter.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// ---------- principal / auth failure ----------

type principal struct {
	method    string // "session" or "token"
	sessionID string
	csrf      string
	tokenID   string
	name      string
}

type authFailure int

const (
	authOK authFailure = iota
	authMissing
	authInvalidToken
	authInvalidSession
	authCSRF
)

func isMutating(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

func constantTimeEqual(a, b string) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return r.Header.Get("X-Forwarded-Proto") == "https"
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, id string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    id,
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		Expires:  expires,
		MaxAge:   int(sessionTTL.Seconds()),
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

var errNoAuth = errors.New("no authentication supplied")
