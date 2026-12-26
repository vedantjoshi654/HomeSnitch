package api

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// TestEmbeddedPWAIsServed verifies that the production frontend build is
// actually embedded in the Go binary: the real Vite index.html is served,
// every referenced hashed asset resolves with immutable caching, PWA metadata
// is reachable, and the CSP is compatible with the built output.
func TestEmbeddedPWAIsServed(t *testing.T) {
	e := newTestEnv(t, nil)
	if !e.srv.EmbeddedIndex() {
		t.Fatal("EmbeddedIndex() = false; the production build must be copied into internal/api/webdist")
	}

	status, index, hdr := e.request(http.MethodGet, "/", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("GET / = %d", status)
	}
	html := string(index)
	if !strings.Contains(html, `<div id="root"></div>`) || strings.Contains(html, "not been built into this binary") {
		t.Fatalf("served index is not the built PWA shell:\n%s", html)
	}
	if hdr.Get("Cache-Control") != "no-cache" {
		t.Errorf("index Cache-Control = %q", hdr.Get("Cache-Control"))
	}
	if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("index Content-Type = %q", ct)
	}

	// CSP must allow self-hosted scripts, WebSocket connections and data: QR images.
	csp := hdr.Get("Content-Security-Policy")
	for _, want := range []string{"script-src 'self'", "img-src 'self' data: blob:", "connect-src 'self' ws: wss:", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP missing %q: %q", want, csp)
		}
	}
	// The shell must not contain inline scripts or inline event handlers,
	// which the strict script-src would block.
	for _, tag := range regexp.MustCompile(`(?i)<script\b[^>]*>`).FindAllString(html, -1) {
		if !regexp.MustCompile(`(?i)\bsrc\s*=`).MatchString(tag) {
			t.Errorf("index.html contains an inline <script> that CSP script-src 'self' would block: %s", tag)
		}
	}
	if regexp.MustCompile(`(?i)\son[a-z]+\s*=`).MatchString(html) {
		t.Error("index.html contains an inline event handler attribute")
	}

	// Every hashed asset referenced by index.html must resolve.
	assetRe := regexp.MustCompile(`(?:src|href)="(/assets/[^"]+)"`)
	matches := assetRe.FindAllStringSubmatch(html, -1)
	if len(matches) < 2 {
		t.Fatalf("index references %d hashed assets, want at least a JS and a CSS bundle:\n%s", len(matches), html)
	}
	for _, m := range matches {
		path := m[1]
		status, body, ah := e.request(http.MethodGet, path, nil, nil)
		if status != http.StatusOK || len(body) == 0 {
			t.Errorf("asset %s = %d (%d bytes)", path, status, len(body))
			continue
		}
		if got := ah.Get("Cache-Control"); !strings.Contains(got, "immutable") || !strings.Contains(got, "max-age=31536000") {
			t.Errorf("asset %s Cache-Control = %q, want immutable long cache", path, got)
		}
		ct := ah.Get("Content-Type")
		if strings.HasSuffix(path, ".js") && !strings.Contains(ct, "javascript") {
			t.Errorf("asset %s Content-Type = %q", path, ct)
		}
		if strings.HasSuffix(path, ".css") && !strings.Contains(ct, "text/css") {
			t.Errorf("asset %s Content-Type = %q", path, ct)
		}
	}

	// PWA manifest and service worker are served with no-cache so updates land.
	status, manifest, mh := e.request(http.MethodGet, "/manifest.json", nil, nil)
	if status != http.StatusOK || !strings.Contains(string(manifest), `"short_name": "HomeSnitch"`) || !strings.Contains(string(manifest), "standalone") {
		t.Errorf("manifest = %d %s", status, manifest)
	}
	if mh.Get("Cache-Control") != "no-cache" {
		t.Errorf("manifest Cache-Control = %q", mh.Get("Cache-Control"))
	}
	status, sw, sh := e.request(http.MethodGet, "/sw.js", nil, nil)
	if status != http.StatusOK || !strings.Contains(string(sw), "homesnitch-") || sh.Get("Cache-Control") != "no-cache" {
		t.Errorf("sw.js = %d cache=%q", status, sh.Get("Cache-Control"))
	}
	// The service worker must never cache API responses.
	if !strings.Contains(string(sw), "url.pathname.startsWith('/api/')") {
		t.Error("sw.js does not exclude /api/ from caching")
	}

	// Registered PWA icons resolve as real PNGs.
	for _, icon := range []string{"/icons/icon-192.png", "/icons/icon-512.png", "/icons/icon-maskable-512.png"} {
		status, body, ih := e.request(http.MethodGet, icon, nil, nil)
		if status != http.StatusOK || len(body) < 100 || string(body[:8]) != "\x89PNG\r\n\x1a\n" {
			t.Errorf("icon %s = %d (%d bytes, png=%v)", icon, status, len(body), len(body) >= 8 && string(body[:8]) == "\x89PNG\r\n\x1a\n")
		}
		if ih.Get("Content-Type") != "image/png" {
			t.Errorf("icon %s Content-Type = %q", icon, ih.Get("Content-Type"))
		}
	}

	// Client-side routes fall back to the same shell.
	status, fallback, fh := e.request(http.MethodGet, "/devices/7f3c1a2b", nil, nil)
	if status != http.StatusOK || string(fallback) != html {
		t.Errorf("SPA deep-link fallback = %d, same body=%v", status, string(fallback) == html)
	}
	if fh.Get("Cache-Control") != "no-cache" {
		t.Errorf("fallback Cache-Control = %q", fh.Get("Cache-Control"))
	}

	// The built bundle must not contain eval/new Function calls blocked by CSP.
	status, js, _ := e.request(http.MethodGet, matches[0][1], nil, nil)
	if status == http.StatusOK && regexp.MustCompile(`\beval\(`).Match(js) {
		t.Error("built JS bundle contains eval(), incompatible with script-src 'self'")
	}

	// Unknown API routes still return JSON errors, never the SPA shell.
	status, body, _ := e.request(http.MethodGet, "/api/definitely-not-a-route", nil, nil)
	if status != http.StatusNotFound || !strings.Contains(string(body), `"not_found"`) || strings.Contains(string(body), "<div id=\"root\">") {
		t.Errorf("unknown API route = %d %s", status, body)
	}

	_ = mh
	_ = fh
}
