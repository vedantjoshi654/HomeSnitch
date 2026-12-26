package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/homesnitch/homesnitch/internal/dns"
	"github.com/homesnitch/homesnitch/internal/enrich"
	"github.com/homesnitch/homesnitch/internal/model"
	"github.com/homesnitch/homesnitch/internal/policy"
	"github.com/homesnitch/homesnitch/internal/storage"
)

// ---------- schedules ----------

func (s *Server) reloadPolicy(ctx context.Context) {
	if s.deps.Policy != nil {
		_ = s.deps.Policy.Reload(ctx)
	}
}

func (s *Server) handleListSchedules(w http.ResponseWriter, r *http.Request) {
	list, err := s.deps.Store.ListSchedules(r.Context())
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"schedules": list})
}

func (s *Server) handleCreateSchedule(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var sc model.Schedule
	if err := decodeJSON(w, r, &sc); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	sc.ID = ""
	sc.Name = strings.TrimSpace(sc.Name)
	created, err := s.deps.Store.CreateSchedule(ctx, sc)
	if err != nil {
		if isValidationErr(err) {
			writeError(w, http.StatusBadRequest, "invalid_schedule", err.Error())
			return
		}
		writeInternal(w, s, r, err)
		return
	}
	s.reloadPolicy(ctx)
	s.changed(ctx)
	writeJSON(w, http.StatusCreated, map[string]any{"schedule": created})
}

func (s *Server) handleUpdateSchedule(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := chi.URLParam(r, "id")
	var sc model.Schedule
	if err := decodeJSON(w, r, &sc); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	sc.ID = id
	sc.Name = strings.TrimSpace(sc.Name)
	updated, err := s.deps.Store.UpdateSchedule(ctx, sc)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "No such schedule.")
			return
		}
		if isValidationErr(err) {
			writeError(w, http.StatusBadRequest, "invalid_schedule", err.Error())
			return
		}
		writeInternal(w, s, r, err)
		return
	}
	s.reloadPolicy(ctx)
	s.changed(ctx)
	writeJSON(w, http.StatusOK, map[string]any{"schedule": updated})
}

func (s *Server) handleDeleteSchedule(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := chi.URLParam(r, "id")
	if err := s.deps.Store.DeleteSchedule(ctx, id); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "No such schedule.")
			return
		}
		writeInternal(w, s, r, err)
		return
	}
	s.reloadPolicy(ctx)
	s.changed(ctx)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

// isValidationErr distinguishes input validation errors from SQLite failures.
func isValidationErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	for _, prefix := range []string{
		"schedule name is required", "invalid target_type", "invalid class target",
		"target_id is required", "invalid action", "start_hhmm and end_hhmm must be HH:MM",
		"days_mask must be between",
	} {
		if strings.HasPrefix(msg, prefix) {
			return true
		}
	}
	return false
}

// ---------- playbooks ----------

func (s *Server) handleGetPlaybooks(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"playbooks": s.deps.Store.AllPlaybooks(r.Context())})
}

func (s *Server) handleSetPlaybook(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	class := model.PolicyClass(strings.ToUpper(strings.TrimSpace(chi.URLParam(r, "class"))))
	if !class.Valid() {
		writeError(w, http.StatusBadRequest, "invalid_class", "class must be one of A, B, C, or D.")
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if req.Enabled == nil {
		writeError(w, http.StatusBadRequest, "bad_request", "enabled (true or false) is required.")
		return
	}
	if err := s.deps.Store.SetPlaybook(ctx, class, *req.Enabled); err != nil {
		writeInternal(w, s, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"playbooks": s.deps.Store.AllPlaybooks(ctx)})
}

// ---------- settings / runtime ----------

type telegramInfo struct {
	Configured bool   `json:"configured"`
	ChatIDSet  bool   `json:"chat_id_set"`
	Note       string `json:"note,omitempty"`
}

type settingsResponse struct {
	Version             string            `json:"version"`
	Interface           string            `json:"interface"`
	HostIP              string            `json:"host_ip"`
	LANSubnet           string            `json:"lan_subnet"`
	HTTPAddr            string            `json:"http_addr"`
	DNSAddr             string            `json:"dns_addr"`
	DNSListening        bool              `json:"dns_listening"`
	DNSError            string            `json:"dns_error,omitempty"`
	EBPFActive          bool              `json:"ebpf_active"`
	EBPFAttached        bool              `json:"ebpf_attached"`
	EBPFError           string            `json:"ebpf_error,omitempty"`
	ARPInterceptEnabled bool              `json:"arp_intercept_enabled"`
	UptimeSeconds       int64             `json:"uptime_seconds"`
	GeoIP               *enrich.GeoStatus `json:"geoip,omitempty"`
	DNSStats            *dns.Stats        `json:"dns_stats,omitempty"`
	Lists               *dns.ListStatus   `json:"lists,omitempty"`
	Telegram            telegramInfo      `json:"telegram"`
	Playbooks           map[string]bool   `json:"playbooks"`
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	info := map[string]any{}
	if s.deps.Info != nil {
		info = s.deps.Info()
	}
	resp := settingsResponse{
		Version:             firstNonEmpty(asString(info["version"]), s.deps.Version),
		Interface:           asString(info["interface"]),
		HostIP:              asString(info["host_ip"]),
		LANSubnet:           asString(info["lan_subnet"]),
		HTTPAddr:            firstNonEmpty(asString(info["http_addr"]), r.Host),
		DNSAddr:             asString(info["dns_addr"]),
		DNSListening:        asBool(info["dns_listening"]),
		DNSError:            asString(info["dns_error"]),
		EBPFActive:          asBool(info["ebpf_active"]),
		EBPFAttached:        asBool(info["ebpf_attached"]),
		EBPFError:           asString(info["ebpf_error"]),
		ARPInterceptEnabled: asBool(info["arp_intercept_enabled"]),
		UptimeSeconds:       asInt64(info["uptime_seconds"]),
		Playbooks:           s.deps.Store.AllPlaybooks(ctx),
	}
	if g, ok := info["geoip"].(enrich.GeoStatus); ok {
		resp.GeoIP = &g
	}
	if st, ok := info["dns_stats"].(dns.Stats); ok {
		resp.DNSStats = &st
	}
	if s.deps.DNS != nil {
		ls := s.deps.DNS.ListStatus()
		resp.Lists = &ls
	}
	if s.deps.Notifier != nil {
		resp.Telegram = telegramInfo{
			Configured: s.deps.Notifier.Enabled(),
			ChatIDSet:  s.deps.Notifier.ChatID() != "",
			Note:       s.deps.Notifier.Note(),
		}
	} else {
		resp.Telegram.Note = "Telegram notifications are not configured."
	}
	writeJSON(w, http.StatusOK, resp)
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (s *Server) handleTelegramTest(w http.ResponseWriter, r *http.Request) {
	if s.deps.Notifier == nil || !s.deps.Notifier.Enabled() {
		msg := "Telegram is not configured. Start HomeSnitch with --telegram-token and --telegram-chat-id (or HOMESNITCH_TELEGRAM_TOKEN / HOMESNITCH_TELEGRAM_CHAT_ID) and restart."
		if s.deps.Notifier != nil && s.deps.Notifier.Note() != "" {
			msg = s.deps.Notifier.Note() + " " + msg
		}
		writeError(w, http.StatusBadRequest, "telegram_not_configured", msg)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	err := s.deps.Notifier.Send(ctx, "HomeSnitch test message: alerts from your home network will appear here.")
	if err != nil {
		writeError(w, http.StatusBadGateway, "telegram_failed", "Telegram did not accept the message: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Test message sent to Telegram."})
}

// ---------- blocklists ----------

func (s *Server) handleGetLists(w http.ResponseWriter, r *http.Request) {
	if s.deps.DNS == nil {
		writeError(w, http.StatusServiceUnavailable, "dns_unavailable", "The DNS sinkhole is not initialized on this daemon.")
		return
	}
	writeJSON(w, http.StatusOK, s.deps.DNS.ListStatus())
}

func (s *Server) handleRefreshLists(w http.ResponseWriter, r *http.Request) {
	if s.deps.DNS == nil {
		writeError(w, http.StatusServiceUnavailable, "dns_unavailable", "The DNS sinkhole is not initialized on this daemon.")
		return
	}
	status := s.deps.DNS.ListStatus()
	if !status.FetchEnabled {
		writeError(w, http.StatusConflict, "fetch_disabled",
			"Blocklist downloads are disabled (--no-list-fetch). Restart without that flag to refresh from the internet.")
		return
	}
	s.refreshMu.Lock()
	if s.refreshRunning {
		s.refreshMu.Unlock()
		writeJSON(w, http.StatusAccepted, map[string]any{
			"started": false, "message": "A blocklist refresh is already running.", "lists": status,
		})
		return
	}
	s.refreshRunning = true
	s.refreshMu.Unlock()

	go func() {
		defer func() {
			s.refreshMu.Lock()
			s.refreshRunning = false
			s.refreshMu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		if err := s.deps.DNS.RefreshLists(ctx); err != nil &&
			!errors.Is(err, dns.ErrRefreshInProgress) && !errors.Is(err, context.Canceled) {
			s.log.Printf("api: blocklist refresh finished with errors: %v", err)
		}
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{
		"started": true, "message": "Blocklist refresh started in the background. Reload in a few minutes for results.", "lists": status,
	})
}

func (s *Server) handleBlocklistSearch(w http.ResponseWriter, r *http.Request) {
	resp := map[string]any{
		"query":      "",
		"results":    []dns.RuleMatch{},
		"total":      0,
		"categories": map[string]int{},
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	resp["query"] = q
	if s.deps.DNS != nil {
		if rs := s.deps.DNS.Rules(); rs != nil {
			limit := queryInt(r, "limit", 25)
			resp["results"] = rs.Search(q, limit)
			resp["total"] = rs.Count()
			resp["categories"] = rs.Categories()
			resp["loaded_at"] = rs.LoadedAt().Unix()
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// ---------- signed configuration bundles ----------

func (s *Server) handleExportBundle(w http.ResponseWriter, r *http.Request) {
	b, err := policy.ExportBundle(r.Context(), s.deps.Store, s.now())
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	filename := fmt.Sprintf("homesnitch-config-%s.json", s.now().Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.Header().Set("X-Bundle-SHA256", b.SHA256)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(raw, '\n'))
}

func (s *Server) handleImportBundle(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	const maxBundle = 4 << 20
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBundle+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Could not read the uploaded bundle.")
		return
	}
	if len(raw) > maxBundle {
		writeError(w, http.StatusRequestEntityTooLarge, "too_large", "The bundle is larger than 4 MB.")
		return
	}
	var b model.ConfigBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "The uploaded file is not valid JSON: "+err.Error())
		return
	}
	if len(raw) > 0 && b.SchemaVersion == 0 && b.SHA256 == "" {
		writeError(w, http.StatusBadRequest, "invalid_bundle", "The uploaded JSON is not a HomeSnitch configuration bundle.")
		return
	}
	if err := policy.ImportBundle(ctx, s.deps.Store, b); err != nil {
		switch {
		case errors.Is(err, policy.ErrBundleSignature):
			writeError(w, http.StatusBadRequest, "invalid_signature",
				"The bundle signature does not match its contents (it was edited or truncated). Nothing was imported.")
		case errors.Is(err, policy.ErrBundleSchema):
			writeError(w, http.StatusBadRequest, "unsupported_schema", err.Error())
		case errors.Is(err, policy.ErrBundleInvalid):
			writeError(w, http.StatusBadRequest, "invalid_bundle", err.Error())
		default:
			writeInternal(w, s, r, err)
		}
		return
	}
	s.reloadPolicy(ctx)
	s.changed(ctx)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"devices":   len(b.Devices),
		"overrides": len(b.Overrides),
		"schedules": len(b.Schedules),
		"playbooks": b.Playbooks,
		"sha256":    b.SHA256,
	})
}

// ---------- API tokens / QR pairing ----------

type pairingPayload struct {
	V            int    `json:"v"`
	URL          string `json:"url"`
	BaseURL      string `json:"base_url,omitempty"`
	LANURL       string `json:"lan_url,omitempty"`
	TailscaleURL string `json:"tailscale_url,omitempty"`
	Token        string `json:"token"`
}

type pairingInfo struct {
	URL          string `json:"url"`
	LANURL       string `json:"lan_url,omitempty"`
	TailscaleURL string `json:"tailscale_url,omitempty"`
	Token        string `json:"token"`
	Payload      string `json:"payload"`
}

func detectCompanionURLs(r *http.Request) (lanURL, tailscaleURL string) {
	scheme := "http"
	if isHTTPS(r) {
		scheme = "https"
	}
	port := "8080"
	if _, p, err := net.SplitHostPort(r.Host); err == nil && p != "" {
		port = p
	}
	_, tsNet, _ := net.ParseCIDR("100.64.0.0/10")
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "", ""
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip4 := ipn.IP.To4()
		if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() {
			continue
		}
		if tsNet != nil && tsNet.Contains(ip4) {
			if tailscaleURL == "" {
				tailscaleURL = fmt.Sprintf("%s://%s:%s", scheme, ip4.String(), port)
			}
			continue
		}
		if ip4.IsPrivate() && lanURL == "" {
			lanURL = fmt.Sprintf("%s://%s:%s", scheme, ip4.String(), port)
		}
	}
	return lanURL, tailscaleURL
}

func (s *Server) handleAndroidSync(w http.ResponseWriter, r *http.Request) {
	var rep model.AndroidSyncReport
	if err := decodeJSON(w, r, &rep); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	rep.DeviceName = strings.TrimSpace(rep.DeviceName)
	if rep.DeviceName == "" {
		rep.DeviceName = "Android Device"
	}
	if len(rep.DeviceName) > 64 {
		rep.DeviceName = rep.DeviceName[:64]
	}
	if len(rep.TopBlocked) > 25 {
		rep.TopBlocked = rep.TopBlocked[:25]
	}
	rep.SyncedAt = s.now().Unix()
	keyName := rep.DeviceName
	if p := principalFrom(r.Context()); p != nil && p.tokenID != "" {
		keyName = p.tokenID
	}
	raw, _ := json.Marshal(rep)
	if err := s.deps.Store.SetConfig(r.Context(), "android.sync."+keyName, string(raw)); err != nil {
		writeInternal(w, s, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "report": rep})
}

func (s *Server) handleListAndroidSyncs(w http.ResponseWriter, r *http.Request) {
	rows, err := s.deps.Store.ListConfigsByPrefix(r.Context(), "android.sync.")
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	reports := make([]model.AndroidSyncReport, 0, len(rows))
	for _, raw := range rows {
		var rep model.AndroidSyncReport
		if json.Unmarshal([]byte(raw), &rep) == nil {
			reports = append(reports, rep)
		}
	}
	sort.Slice(reports, func(i, j int) bool { return reports[i].SyncedAt > reports[j].SyncedAt })
	writeJSON(w, http.StatusOK, map[string]any{"shields": reports})
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	tokens, err := s.deps.Store.ListAPITokens(r.Context())
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": tokens})
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "Give the token a name, for example \"Pixel phone\".")
		return
	}
	if len(name) > 64 {
		writeError(w, http.StatusBadRequest, "bad_request", "Token name must be 64 characters or fewer.")
		return
	}
	token, err := newAPIToken()
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	tok, err := s.deps.Store.CreateAPIToken(ctx, name, hashToken(token), s.now().Unix())
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	tok.Token = token
	base := clientURL(r)
	lanURL, tsURL := detectCompanionURLs(r)
	if lanURL == "" {
		lanURL = base
	}
	payloadJSON, _ := json.Marshal(pairingPayload{
		V:            1,
		URL:          base,
		BaseURL:      lanURL,
		LANURL:       lanURL,
		TailscaleURL: tsURL,
		Token:        token,
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"token": tok,
		"pairing": pairingInfo{
			URL:          base,
			LANURL:       lanURL,
			TailscaleURL: tsURL,
			Token:        token,
			Payload:      string(payloadJSON),
		},
	})
}

func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := s.deps.Store.RevokeAPIToken(r.Context(), id, s.now().Unix()); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "No such active token.")
			return
		}
		writeInternal(w, s, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}
