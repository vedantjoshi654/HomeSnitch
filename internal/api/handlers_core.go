package api

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/go-chi/chi/v5"

	"github.com/homesnitch/homesnitch/internal/enrich"
	"github.com/homesnitch/homesnitch/internal/model"
	"github.com/homesnitch/homesnitch/internal/storage"
)

// annotate fills the manual/schedule/playbook flag fields from the policy
// engine so the UI explains exactly why a device is restricted.
func (s *Server) annotate(dev *model.Device, now time.Time) {
	if s.deps.Policy != nil {
		s.deps.Policy.Apply(dev, now)
		return
	}
	dev.ManualFlags = dev.ComputeManualFlags()
	dev.EffectiveFlags = dev.ManualFlags
	dev.ScheduleFlags = 0
	dev.PlaybookFlags = 0
	dev.ScheduledActions = nil
}

// changed notifies the daemon that policy-affecting state changed.
func (s *Server) changed(ctx context.Context) {
	if s.deps.OnConfigChanged != nil {
		s.deps.OnConfigChanged(ctx)
	}
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	ov, err := s.defaultOverview(r.Context())
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ov)
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.now()
	summaries, err := s.deps.Store.ListDeviceSummaries(ctx, now.Unix())
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	classFilter := strings.TrimSpace(r.URL.Query().Get("class"))
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	out := make([]model.DeviceSummary, 0, len(summaries))
	for i := range summaries {
		ds := &summaries[i]
		s.annotate(&ds.Device, now)
		if classFilter != "" && string(ds.PolicyClass) != classFilter {
			continue
		}
		if q != "" {
			hay := strings.ToLower(ds.Name() + " " + ds.Hostname + " " + ds.Vendor + " " + ds.PrimaryMAC + " " + ds.CurrentIP)
			if !strings.Contains(hay, q) {
				continue
			}
		}
		out = append(out, *ds)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"devices":      out,
		"generated_at": now.Unix(),
	})
}

func (s *Server) findSummary(ctx context.Context, id string, now time.Time) (model.DeviceSummary, bool, error) {
	summaries, err := s.deps.Store.ListDeviceSummaries(ctx, now.Unix())
	if err != nil {
		return model.DeviceSummary{}, false, err
	}
	for _, ds := range summaries {
		if ds.ID == id {
			s.annotate(&ds.Device, now)
			return ds, true, nil
		}
	}
	return model.DeviceSummary{}, false, nil
}

func (s *Server) summaryFallback(ctx context.Context, dev model.Device, now time.Time) model.DeviceSummary {
	if ds, ok, err := s.findSummary(ctx, dev.ID, now); err == nil && ok {
		return ds
	}
	ds := model.DeviceSummary{Device: dev}
	s.annotate(&ds.Device, now)
	ds.BytesTotal24h = ds.BytesOut24h + ds.BytesIn24h
	ds.ActiveBypass = ds.BypassUntil > now.Unix()
	if ds.ActiveBypass {
		ds.BypassRemainingS = ds.BypassUntil - now.Unix()
	}
	return ds
}

func (s *Server) loadDevice(w http.ResponseWriter, r *http.Request) (model.Device, bool) {
	dev, err := s.deps.Store.GetDevice(r.Context(), chi.URLParam(r, "id"))
	if errors.Is(err, storage.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "No such device.")
		return dev, false
	}
	if err != nil {
		writeInternal(w, s, r, err)
		return dev, false
	}
	return dev, true
}

func (s *Server) handleGetDevice(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.now()
	dev, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	s.annotate(&dev, now)
	summary, found, err := s.findSummary(ctx, dev.ID, now)
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	if !found {
		summary = model.DeviceSummary{Device: dev}
		summary.ActiveBypass = dev.BypassUntil > now.Unix()
		if summary.ActiveBypass {
			summary.BypassRemainingS = dev.BypassUntil - now.Unix()
		}
	}
	summary.BytesTotal24h = summary.BytesOut24h + summary.BytesIn24h
	summary.Device = dev // keep annotated flags identical to the top-level device

	hourly, err := s.deps.Store.HourlyTraffic(ctx, dev.ID, now.Unix()-86400)
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	top, err := s.deps.Store.TopDestinations(ctx, dev.ID, now.Unix()-7*86400, 10)
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	recentDNS, err := s.deps.Store.RecentDNS(ctx, dev.ID, 50)
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	overrides, err := s.deps.Store.ListDomainOverrides(ctx, dev.ID)
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	bypassDomains, err := s.deps.Store.BypassDomains(ctx, dev.ID, now.Unix()-7*86400)
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	macs, err := s.deps.Store.ListDeviceMACs(ctx, dev.ID)
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	if macs == nil {
		macs = []string{}
	}
	dayStart := storage.LocalDayStart(now)
	totalToday, blockedToday, _, err := s.deps.Store.DeviceDNSActionCounts(ctx, dev.ID, dayStart)
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	var topExternal *model.Destination
	for i := range top {
		if top[i].Country != "LAN" {
			d := top[i]
			topExternal = &d
			break
		}
	}
	detail := model.DeviceDetail{
		Device:          dev,
		Summary:         summary,
		Hourly:          hourly,
		TopDestinations: top,
		RecentDNS:       recentDNS,
		Overrides:       overrides,
		BypassDomains:   bypassDomains,
		BlockedToday:    blockedToday,
		TotalToday:      totalToday,
		TopExternal:     topExternal,
		PlainSummary:    enrich.PlainDeviceSummary(dev, summary, top),
		MACs:            macs,
	}
	if detail.Hourly == nil {
		detail.Hourly = []model.TrafficPoint{}
	}
	if detail.TopDestinations == nil {
		detail.TopDestinations = []model.Destination{}
	}
	if detail.RecentDNS == nil {
		detail.RecentDNS = []model.DNSLog{}
	}
	if detail.Overrides == nil {
		detail.Overrides = []model.DomainOverride{}
	}
	if detail.BypassDomains == nil {
		detail.BypassDomains = []model.BypassDomain{}
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handlePatchPolicy(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.now()
	dev, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	var patch model.PolicyPatch
	if err := decodeJSON(w, r, &patch); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if patch.ARPIntercept != nil && *patch.ARPIntercept {
		if !s.deps.EnableARPIntercept {
			writeError(w, http.StatusConflict, "arp_disabled",
				"ARP interception is turned off globally. Start HomeSnitch with --enable-arp-intercept before enabling it for a device.")
			return
		}
		class := dev.PolicyClass
		if patch.PolicyClass != nil {
			class = *patch.PolicyClass
		}
		if class != model.ClassC {
			writeError(w, http.StatusBadRequest, "arp_requires_iot_class",
				"Selective ARP interception is only available for Class C (Smart Home / IoT) devices.")
			return
		}
	}
	if patch.PolicyClass != nil && !patch.PolicyClass.Valid() {
		writeError(w, http.StatusBadRequest, "invalid_class", "policy_class must be one of A, B, C, or D.")
		return
	}
	updated, err := s.deps.Store.UpdateDevicePolicy(ctx, dev.ID, patch)
	if errors.Is(err, storage.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "No such device.")
		return
	}
	if err != nil {
		if strings.Contains(err.Error(), "invalid policy_class") {
			writeError(w, http.StatusBadRequest, "invalid_class", "policy_class must be one of A, B, C, or D.")
			return
		}
		writeInternal(w, s, r, err)
		return
	}
	s.changed(ctx)
	s.annotate(&updated, now)
	writeJSON(w, http.StatusOK, map[string]any{"device": updated})
}

func parseMinutes(v int) (int, bool) {
	if v <= 0 || v > 1440 {
		return 0, false
	}
	return v, true
}

func (s *Server) handleSetBypass(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.now()
	dev, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	var req struct {
		Minutes int `json:"minutes"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	minutes, valid := parseMinutes(req.Minutes)
	if !valid {
		writeError(w, http.StatusBadRequest, "invalid_minutes", "minutes must be between 1 and 1440 (24 hours).")
		return
	}
	until := now.Unix() + int64(minutes)*60
	if err := s.deps.Store.SetBypass(ctx, dev.ID, until); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "No such device.")
			return
		}
		writeInternal(w, s, r, err)
		return
	}
	s.changed(ctx)
	summary := s.summaryFallback(ctx, dev, now)
	writeJSON(w, http.StatusOK, map[string]any{"device": summary, "bypass_until": until})
}

func (s *Server) handleClearBypass(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.now()
	dev, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	if err := s.deps.Store.SetBypass(ctx, dev.ID, 0); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "No such device.")
			return
		}
		writeInternal(w, s, r, err)
		return
	}
	dev.BypassUntil = 0
	s.changed(ctx)
	writeJSON(w, http.StatusOK, map[string]any{"device": s.summaryFallback(ctx, dev, now)})
}

func (s *Server) handleBypassDomains(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.now()
	dev, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	domains, err := s.deps.Store.BypassDomains(ctx, dev.ID, now.Unix()-7*86400)
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	overrides, err := s.deps.Store.ListDomainOverrides(ctx, dev.ID)
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	allowSet := make(map[string]bool, len(overrides))
	for _, ov := range overrides {
		if ov.Action == "allow" {
			allowSet[ov.Domain] = true
		}
	}
	for i := range domains {
		if allowSet[domains[i].Domain] {
			domains[i].AlwaysAllow = true
		}
	}
	if domains == nil {
		domains = []model.BypassDomain{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"device_id":    dev.ID,
		"bypass_until": dev.BypassUntil,
		"active":       dev.BypassUntil > now.Unix(),
		"domains":      domains,
	})
}

func (s *Server) handleMergeDevice(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	dev, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	var req struct {
		SecondaryID string `json:"secondary_id"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	req.SecondaryID = strings.TrimSpace(req.SecondaryID)
	if req.SecondaryID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "secondary_id is required.")
		return
	}
	if req.SecondaryID == dev.ID {
		writeError(w, http.StatusBadRequest, "bad_request", "A device cannot be merged into itself.")
		return
	}
	if _, err := s.deps.Store.GetDevice(ctx, req.SecondaryID); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "The device to merge was not found.")
			return
		}
		writeInternal(w, s, r, err)
		return
	}
	if err := s.deps.Store.MergeDevices(ctx, dev.ID, req.SecondaryID); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "One of the devices no longer exists.")
			return
		}
		writeInternal(w, s, r, err)
		return
	}
	s.changed(ctx)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "primary_id": dev.ID, "merged_id": req.SecondaryID})
}

// normalizeDomain lowercases, strips a trailing dot, and accepts an optional
// leading "*." wildcard (the override itself already matches subdomains).
func normalizeDomain(raw string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimSuffix(d, ".")
	d = strings.TrimPrefix(d, "*.")
	if d == "" {
		return "", errors.New("domain is required")
	}
	if len(d) > 253 {
		return "", errors.New("domain is too long")
	}
	if strings.HasPrefix(d, ".") || strings.Contains(d, "..") {
		return "", errors.New("domain is not valid")
	}
	for _, r := range d {
		if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '.' && r != '-' && r != '_' && !unicode.IsDigit(r) {
			return "", errors.New("domain contains invalid characters")
		}
	}
	return d, nil
}

func (s *Server) handleListOverrides(w http.ResponseWriter, r *http.Request) {
	dev, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	overrides, err := s.deps.Store.ListDomainOverrides(r.Context(), dev.ID)
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"overrides": overrides})
}

func (s *Server) handleAddOverride(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	dev, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	var req struct {
		Domain string `json:"domain"`
		Action string `json:"action"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	domain, err := normalizeDomain(req.Domain)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_domain", err.Error())
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action != "allow" && action != "block" {
		writeError(w, http.StatusBadRequest, "invalid_action", `action must be "allow" or "block".`)
		return
	}
	if err := s.deps.Store.AddDomainOverride(ctx, dev.ID, domain, action); err != nil {
		writeInternal(w, s, r, err)
		return
	}
	s.changed(ctx)
	overrides, err := s.deps.Store.ListDomainOverrides(ctx, dev.ID)
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"overrides": overrides})
}

func (s *Server) handleDeleteOverride(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	dev, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	domain, err := normalizeDomain(chi.URLParam(r, "domain"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_domain", err.Error())
		return
	}
	if err := s.deps.Store.DeleteDomainOverride(ctx, dev.ID, domain); err != nil {
		writeInternal(w, s, r, err)
		return
	}
	s.changed(ctx)
	overrides, err := s.deps.Store.ListDomainOverrides(ctx, dev.ID)
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"overrides": overrides})
}

func queryInt(r *http.Request, key string, def int) int {
	raw := r.URL.Query().Get(key)
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	return n
}

// hourlySeries merges raw per-flow hourly buckets with rolled-up hourly rows
// so ranges that reach past raw-traffic retention still show data.
func (s *Server) hourlySeries(ctx context.Context, deviceID string, now time.Time, hours int) ([]model.TrafficPoint, error) {
	since := now.Unix() - int64(hours)*3600
	raw, err := s.deps.Store.HourlyTraffic(ctx, deviceID, since)
	if err != nil {
		return nil, err
	}
	rolled, err := s.deps.Store.HourlyTotals(ctx, deviceID, since)
	if err != nil {
		return nil, err
	}
	byTS := make(map[int64]model.TrafficPoint, len(raw)+len(rolled))
	for _, p := range rolled {
		byTS[p.TS] = p
	}
	for _, p := range raw {
		byTS[p.TS] = p
	}
	out := make([]model.TrafficPoint, 0, len(byTS))
	for _, p := range byTS {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TS < out[j].TS })
	return out, nil
}

func (s *Server) handleDeviceTraffic(w http.ResponseWriter, r *http.Request) {
	dev, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	hours := queryInt(r, "hours", 24)
	if hours < 1 || hours > 168 {
		writeError(w, http.StatusBadRequest, "invalid_hours", "hours must be between 1 and 168.")
		return
	}
	points, err := s.hourlySeries(r.Context(), dev.ID, s.now(), hours)
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"device_id": dev.ID, "hours": hours, "points": points})
}

func (s *Server) handleTraffic(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("device_id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "device_id is required.")
		return
	}
	hours := queryInt(r, "hours", 24)
	if hours < 1 || hours > 168 {
		writeError(w, http.StatusBadRequest, "invalid_hours", "hours must be between 1 and 168.")
		return
	}
	if _, ok := s.loadDeviceByID(w, r, id); !ok {
		return
	}
	points, err := s.hourlySeries(r.Context(), id, s.now(), hours)
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"device_id": id, "hours": hours, "points": points})
}

func (s *Server) loadDeviceByID(w http.ResponseWriter, r *http.Request, id string) (model.Device, bool) {
	dev, err := s.deps.Store.GetDevice(r.Context(), id)
	if errors.Is(err, storage.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "No such device.")
		return dev, false
	}
	if err != nil {
		writeInternal(w, s, r, err)
		return dev, false
	}
	return dev, true
}

func (s *Server) handleListAlerts(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	sev := strings.ToLower(strings.TrimSpace(q.Get("severity")))
	if sev != "" && sev != "info" && sev != "warning" && sev != "critical" {
		writeError(w, http.StatusBadRequest, "invalid_severity", "severity must be info, warning, or critical.")
		return
	}
	limit := queryInt(r, "limit", 50)
	if limit < 1 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	offset := queryInt(r, "offset", 0)
	if offset < 0 {
		offset = 0
	}
	unreadOnly := false
	switch strings.ToLower(q.Get("unread")) {
	case "1", "true", "yes":
		unreadOnly = true
	}
	f := model.AlertFilter{
		Severity:   sev,
		DeviceID:   strings.TrimSpace(q.Get("device_id")),
		UnreadOnly: unreadOnly,
		Limit:      limit,
		Offset:     offset,
	}
	alerts, total, err := s.deps.Store.ListAlerts(ctx, f)
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	unread, err := s.deps.Store.UnreadAlertCount(ctx)
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"alerts": alerts, "total": total, "unread": unread, "limit": limit, "offset": offset,
	})
}

func (s *Server) alertIDParam(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "Alert id must be a positive integer.")
		return 0, false
	}
	return id, true
}

func (s *Server) handleReadAlert(w http.ResponseWriter, r *http.Request) {
	id, ok := s.alertIDParam(w, r)
	if !ok {
		return
	}
	if err := s.deps.Store.MarkAlertRead(r.Context(), id); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "No such alert.")
			return
		}
		writeInternal(w, s, r, err)
		return
	}
	unread, err := s.deps.Store.UnreadAlertCount(r.Context())
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id, "unread": unread})
}

func (s *Server) handleReadAllAlerts(w http.ResponseWriter, r *http.Request) {
	n, err := s.deps.Store.MarkAllAlertsRead(r.Context())
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "updated": n, "unread": 0})
}

type receiptResponse struct {
	model.Receipt
	AssumptionText string `json:"assumption_text"`
}

func (s *Server) handleReceipt(w http.ResponseWriter, r *http.Request) {
	rec, err := s.deps.Store.WeeklyReceipt(r.Context(), s.now().Unix())
	if err != nil {
		writeInternal(w, s, r, err)
		return
	}
	writeJSON(w, http.StatusOK, receiptResponse{
		Receipt:        rec,
		AssumptionText: enrich.ReceiptAssumptionText(rec.EstimateAssumption),
	})
}
