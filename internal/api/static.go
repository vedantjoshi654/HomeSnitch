package api

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// webAssets carries the built React PWA. `make build-web` copies web/dist into
// internal/api/webdist before the Go binary is compiled.
//
//go:embed all:webdist
var webAssets embed.FS

// placeholderHTML is served only when the frontend has not been built into
// webdist (for example during early Go-only tests).
const placeholderHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>HomeSnitch</title></head>
<body><main style="font-family: system-ui, sans-serif; max-width: 40rem; margin: 3rem auto; padding: 0 1rem;">
<h1>HomeSnitch</h1><p>The embedded web interface has not been built into this binary yet.
Run <code>make build-web</code> (or <code>cd web &amp;&amp; npm ci &amp;&amp; npm run build</code>) and rebuild the daemon.</p>
<p>The REST API under <code>/api/</code> is available.</p></main></body></html>`

type staticHandler struct {
	sub        fs.FS
	fileServer http.Handler
	index      []byte
	hasIndex   bool
}

func newStaticHandler() *staticHandler {
	sub, err := fs.Sub(webAssets, "webdist")
	if err != nil {
		sub = webAssets
	}
	h := &staticHandler{sub: sub, fileServer: http.FileServer(http.FS(sub))}
	if b, err := fs.ReadFile(sub, "index.html"); err == nil && len(b) > 0 {
		h.index = b
		h.hasIndex = true
	} else {
		h.index = []byte(placeholderHTML)
	}
	return h
}

// EmbeddedIndex reports whether the real built index.html is embedded.
func (s *Server) EmbeddedIndex() bool { return s.static.hasIndex }

// serve serves an existing static file or falls back to index.html so
// client-side routes such as /devices/abc work on a hard refresh.
func (h *staticHandler) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") {
		writeError(w, http.StatusNotFound, "not_found", "No such API endpoint.")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	clean := path.Clean("/" + r.URL.Path)
	rel := strings.TrimPrefix(clean, "/")
	if rel != "" && rel != "." && !strings.HasPrefix(rel, "..") && !strings.Contains(rel, "/../") {
		if f, err := h.sub.Open(rel); err == nil {
			st, statErr := f.Stat()
			_ = f.Close()
			if statErr == nil && !st.IsDir() {
				switch {
				case strings.HasPrefix(rel, "assets/"):
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				case rel == "sw.js" || rel == "index.html" || rel == "manifest.json" || rel == "manifest.webmanifest" || rel == "registerSW.js":
					w.Header().Set("Cache-Control", "no-cache")
				default:
					w.Header().Set("Cache-Control", "public, max-age=3600")
				}
				h.fileServer.ServeHTTP(w, r)
				return
			}
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(h.index)
}
