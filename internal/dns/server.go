// Package dns implements HomeSnitch's per-device DNS sinkhole: a caching
// forwarding resolver that enforces categorized blocklists, per-device
// overrides, quarantine, and time-boxed bypass windows, while logging every
// decision for the dashboard and weekly receipt.
package dns

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/homesnitch/homesnitch/internal/config"
	"github.com/homesnitch/homesnitch/internal/model"
	"github.com/homesnitch/homesnitch/internal/storage"
	mdns "github.com/miekg/dns"
)

// Config parameterizes the DNS server.
type Config struct {
	ListenAddr      string
	DataDir         string
	Upstreams       []config.Upstream
	FetchEnabled    bool
	RefreshInterval time.Duration
	Logger          *log.Logger
	// Sources overrides the default blocklist sources (tests).
	Sources []Source
	// HTTPClient is used for blocklist downloads (tests).
	HTTPClient *http.Client
	// Lists allows injecting a pre-built list manager (tests).
	Lists *ListManager
	// EffectiveFlags returns the complete effective eBPF flags for a device
	// (manual + active schedules). When nil, only manual flags are used.
	EffectiveFlags func(model.Device) uint32
	// OnDoHQuery is called when a known DoH/DoT endpoint hostname was resolved
	// (and not sinkholed) for a known device, so the daemon can raise an
	// external-DNS alert. The action argument is "allowed" or "bypassed".
	OnDoHQuery func(dev model.Device, domain, action string)
	// OnResolved is called for upstream A/AAAA answers so flow records can
	// correlate external destination IPs back to queried hostnames.
	OnResolved func(ip, domain string, ttl time.Duration)
	// OnDNSAnomaly is called when a device queries a suspicious domain
	// (such as potential DNS tunneling or CNAME cloaking).
	OnDNSAnomaly func(dev model.Device, domain, reason string)
	// Now overrides the clock (tests).
	Now func() time.Time
}

// Stats is a snapshot of resolver counters.
type Stats struct {
	TotalQueries int64  `json:"total_queries"`
	Allowed      int64  `json:"allowed"`
	Blocked      int64  `json:"blocked"`
	Bypassed     int64  `json:"bypassed"`
	DroppedLogs  int64  `json:"dropped_logs"`
	CacheHits    uint64 `json:"cache_hits"`
	CacheMisses  uint64 `json:"cache_misses"`
	CacheSize    int    `json:"cache_size"`
	Rules        int    `json:"rules"`
}

// Server is the DNS sinkhole server.
type Server struct {
	cfg   Config
	store *storage.Store
	lists *ListManager
	cache *Cache

	upstreams []config.Upstream

	udpConn net.PacketConn
	tcpLn   net.Listener
	udpSrv  *mdns.Server
	tcpSrv  *mdns.Server

	logs    chan model.DNSLog
	logWg   sync.WaitGroup
	wg      sync.WaitGroup
	errCh   chan error
	mu      sync.Mutex
	started bool
	ctx     context.Context
	cancel  context.CancelFunc

	shutdownOnce sync.Once
	shutdownErr  error
	logOnce      sync.Once

	upstreamIndex   atomic.Uint64
	totalQueries    atomic.Int64
	allowedQueries  atomic.Int64
	blockedQueries  atomic.Int64
	bypassedQueries atomic.Int64
	droppedLogs     atomic.Int64

	devMu    sync.Mutex
	devCache map[string]cachedDevice

	ovMu    sync.Mutex
	ovCache map[string]overrideCacheEntry
}

type cachedDevice struct {
	dev     model.Device
	ok      bool
	expires time.Time
}

type overrideRule struct {
	domain string
	action string
	labels int
}

type overrideCacheEntry struct {
	rules   []overrideRule
	expires time.Time
}

// NewServer creates a DNS server. Cached blocklists are loaded synchronously;
// downloads happen asynchronously after Start so boot never blocks on the
// network.
func NewServer(cfg Config, store *storage.Store) (*Server, error) {
	if store == nil {
		return nil, errors.New("dns: store is required")
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":53"
	}
	if cfg.Logger == nil {
		cfg.Logger = log.New(io.Discard, "", 0)
	}
	if len(cfg.Upstreams) == 0 {
		ups, err := config.Upstreams(config.Default().UpstreamDNS)
		if err != nil {
			return nil, err
		}
		cfg.Upstreams = ups
	}
	if cfg.RefreshInterval <= 0 {
		cfg.RefreshInterval = 24 * time.Hour
	}
	sources := cfg.Sources
	if sources == nil {
		sources = DefaultSources()
	}
	lists := cfg.Lists
	if lists == nil {
		lists = NewListManager(cfg.DataDir, sources, cfg.FetchEnabled, cfg.HTTPClient, cfg.Logger)
	}
	lists.LoadCached()
	s := &Server{
		cfg:       cfg,
		store:     store,
		lists:     lists,
		cache:     NewCache(10000),
		upstreams: append([]config.Upstream(nil), cfg.Upstreams...),
		logs:      make(chan model.DNSLog, 8192),
		errCh:     make(chan error, 4),
		devCache:  map[string]cachedDevice{},
		ovCache:   map[string]overrideCacheEntry{},
	}
	return s, nil
}

// Start binds UDP and TCP sockets and starts serving. It returns once the
// listeners are bound.
func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return errors.New("dns: server already started")
	}
	if err := ctx.Err(); err != nil {
		s.mu.Unlock()
		return err
	}
	pc, err := net.ListenPacket("udp", s.cfg.ListenAddr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("dns listen udp %s: %w", s.cfg.ListenAddr, err)
	}
	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		// With port 0 the UDP and TCP addresses differ, which is fine for
		// tests; on a real port failure means TCP is unavailable, so fail
		// startup clearly rather than running UDP-only.
		_ = pc.Close()
		s.mu.Unlock()
		return fmt.Errorf("dns listen tcp %s: %w", s.cfg.ListenAddr, err)
	}
	s.ctx, s.cancel = context.WithCancel(ctx)
	s.udpConn = pc
	s.tcpLn = ln
	s.udpSrv = &mdns.Server{PacketConn: pc, Handler: s, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second}
	s.tcpSrv = &mdns.Server{Listener: ln, Handler: s, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: func() time.Duration { return 30 * time.Second }}
	s.started = true
	s.mu.Unlock()

	s.logWg.Add(1)
	go s.logLoop()
	s.wg.Add(2)
	go s.serve("udp", s.udpSrv)
	go s.serve("tcp", s.tcpSrv)
	if s.lists.FetchEnabled() {
		s.wg.Add(1)
		go s.listLoop()
	}
	return nil
}

// Addr returns the bound UDP address (useful with port 0 in tests).
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.udpConn == nil {
		return ""
	}
	return s.udpConn.LocalAddr().String()
}

// Errors reports fatal serve-loop errors.
func (s *Server) Errors() <-chan error { return s.errCh }

func (s *Server) serve(name string, srv *mdns.Server) {
	defer s.wg.Done()
	if err := srv.ActivateAndServe(); err != nil && s.ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
		select {
		case s.errCh <- fmt.Errorf("dns %s: %w", name, err):
		default:
		}
	}
}

// Shutdown stops listeners, drains pending DNS log rows, and waits for
// background goroutines. It is safe to call multiple times.
func (s *Server) Shutdown(ctx context.Context) error {
	s.shutdownOnce.Do(func() {
		s.mu.Lock()
		started := s.started
		cancel := s.cancel
		s.mu.Unlock()
		if !started {
			return
		}
		if cancel != nil {
			cancel()
		}
		if s.udpSrv != nil {
			if err := s.udpSrv.ShutdownContext(ctx); err != nil && !errors.Is(err, context.Canceled) {
				s.shutdownErr = err
			}
		}
		if s.tcpSrv != nil {
			if err := s.tcpSrv.ShutdownContext(ctx); err != nil && !errors.Is(err, context.Canceled) && s.shutdownErr == nil {
				s.shutdownErr = err
			}
		}
		s.wg.Wait()
		s.logWg.Wait()
	})
	return s.shutdownErr
}

// RefreshLists triggers an immediate blocklist download pass.
func (s *Server) RefreshLists(ctx context.Context) error {
	return s.lists.Refresh(ctx)
}

// ListStatus returns blocklist status for the API.
func (s *Server) ListStatus() ListStatus { return s.lists.Status() }

// Rules returns the active rule set.
func (s *Server) Rules() *RuleSet { return s.lists.Rules() }

// Stats returns resolver counters.
func (s *Server) Stats() Stats {
	hits, misses, size := s.cache.Stats()
	return Stats{
		TotalQueries: s.totalQueries.Load(),
		Allowed:      s.allowedQueries.Load(),
		Blocked:      s.blockedQueries.Load(),
		Bypassed:     s.bypassedQueries.Load(),
		DroppedLogs:  s.droppedLogs.Load(),
		CacheHits:    hits,
		CacheMisses:  misses,
		CacheSize:    size,
		Rules:        s.lists.Rules().Count(),
	}
}

// InvalidateIP drops the cached device lookup for a client IP.
func (s *Server) InvalidateIP(ip string) {
	s.devMu.Lock()
	delete(s.devCache, ip)
	s.devMu.Unlock()
}

// InvalidateAll drops every cached device and override lookup. Used after a
// configuration bundle import changes many devices at once.
func (s *Server) InvalidateAll() {
	s.devMu.Lock()
	s.devCache = map[string]cachedDevice{}
	s.devMu.Unlock()
	s.ovMu.Lock()
	s.ovCache = map[string]overrideCacheEntry{}
	s.ovMu.Unlock()
}

// InvalidateOverrides drops cached domain overrides for a device.
func (s *Server) InvalidateOverrides(deviceID string) {
	s.ovMu.Lock()
	delete(s.ovCache, deviceID)
	s.ovMu.Unlock()
}

func (s *Server) now() time.Time {
	if s.cfg.Now != nil {
		return s.cfg.Now()
	}
	return time.Now()
}

func (s *Server) listLoop() {
	defer s.wg.Done()
	s.refreshOnce()
	ticker := time.NewTicker(s.cfg.RefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			s.refreshOnce()
		}
	}
}

func (s *Server) refreshOnce() {
	if s.ctx == nil || s.ctx.Err() != nil {
		return
	}
	ctx, cancel := context.WithTimeout(s.ctx, 5*time.Minute)
	defer cancel()
	if err := s.lists.Refresh(ctx); err != nil && s.ctx.Err() == nil {
		s.cfg.Logger.Printf("dns: blocklist refresh finished with errors: %v", err)
	}
}

func (s *Server) logLoop() {
	defer s.logWg.Done()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	batch := make([]model.DNSLog, 0, 256)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := s.store.InsertDNSLogs(ctx, batch)
		cancel()
		if err != nil {
			s.cfg.Logger.Printf("dns: write %d DNS log rows: %v", len(batch), err)
		}
		batch = batch[:0]
	}
	for {
		select {
		case l := <-s.logs:
			batch = append(batch, l)
			if len(batch) >= 256 {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-s.ctx.Done():
			for {
				select {
				case l := <-s.logs:
					batch = append(batch, l)
					if len(batch) >= 256 {
						flush()
					}
				default:
					flush()
					return
				}
			}
		}
	}
}

func (s *Server) enqueueLog(l model.DNSLog) {
	select {
	case s.logs <- l:
	default:
		n := s.droppedLogs.Add(1)
		if n == 1 || n%1000 == 0 {
			s.cfg.Logger.Printf("dns: log queue full, dropped %d decision(s)", n)
		}
	}
}

func remoteIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return host
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}

func (s *Server) deviceForIP(ip string, now time.Time) (model.Device, bool) {
	if ip == "" {
		return model.Device{}, false
	}
	s.devMu.Lock()
	if e, ok := s.devCache[ip]; ok && now.Before(e.expires) {
		s.devMu.Unlock()
		return e.dev, e.ok
	}
	s.devMu.Unlock()
	var dev model.Device
	found := false
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	d, err := s.store.GetDeviceByIP(ctx, ip)
	cancel()
	if err == nil {
		dev = d
		found = true
	}
	s.devMu.Lock()
	if len(s.devCache) > 2048 {
		s.devCache = map[string]cachedDevice{}
	}
	s.devCache[ip] = cachedDevice{dev: dev, ok: found, expires: now.Add(2 * time.Second)}
	s.devMu.Unlock()
	return dev, found
}

func (s *Server) rulesForDevice(dev model.Device, now time.Time) []overrideRule {
	if dev.ID == "" {
		return nil
	}
	s.ovMu.Lock()
	if e, ok := s.ovCache[dev.ID]; ok && now.Before(e.expires) {
		rules := e.rules
		s.ovMu.Unlock()
		return rules
	}
	s.ovMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	list, err := s.store.ListDomainOverrides(ctx, dev.ID)
	cancel()
	if err != nil {
		list = nil
	}
	rules := make([]overrideRule, 0, len(list))
	for _, o := range list {
		d := NormalizeDomain(o.Domain)
		if d == "" {
			continue
		}
		rules = append(rules, overrideRule{domain: d, action: o.Action, labels: strings.Count(d, ".") + 1})
	}
	// Most specific domain first so "ads.example.com" wins over "example.com".
	sort.Slice(rules, func(i, j int) bool {
		if rules[i].labels != rules[j].labels {
			return rules[i].labels > rules[j].labels
		}
		return rules[i].domain < rules[j].domain
	})
	s.ovMu.Lock()
	if len(s.ovCache) > 2048 {
		s.ovCache = map[string]overrideCacheEntry{}
	}
	s.ovCache[dev.ID] = overrideCacheEntry{rules: rules, expires: now.Add(2 * time.Second)}
	s.ovMu.Unlock()
	return rules
}

func matchOverride(rules []overrideRule, domain string) string {
	for _, r := range rules {
		if domain == r.domain || strings.HasSuffix(domain, "."+r.domain) {
			return r.action
		}
	}
	return ""
}

type decision struct {
	Action   string // allowed | blocked | bypassed
	Category string
	Sinkhole bool
}

func (s *Server) decide(dev model.Device, domain string, now time.Time) decision {
	flags := dev.ComputeManualFlags()
	if s.cfg.EffectiveFlags != nil {
		flags = s.cfg.EffectiveFlags(dev)
	}
	if flags&model.FlagDropAll != 0 {
		return decision{Action: "blocked", Category: "quarantine", Sinkhole: true}
	}
	listedCat, listed := s.lists.Rules().Match(domain)
	override := matchOverride(s.rulesForDevice(dev, now), domain)
	if override == "block" {
		return decision{Action: "blocked", Category: "manual", Sinkhole: true}
	}
	if override == "allow" {
		if listed {
			return decision{Action: "allowed", Category: listedCat}
		}
		return decision{Action: "allowed", Category: "override"}
	}
	if listed {
		if !dev.BlockTelemetry && listedCat == "telemetry" {
			return decision{Action: "allowed", Category: "clean"}
		}
		if dev.BypassUntil > now.Unix() {
			return decision{Action: "bypassed", Category: listedCat}
		}
		return decision{Action: "blocked", Category: listedCat, Sinkhole: true}
	}
	return decision{Action: "allowed", Category: "clean"}
}

func qtypeString(qt uint16) string {
	if s, ok := mdns.TypeToString[qt]; ok {
		return s
	}
	return fmt.Sprintf("TYPE%d", qt)
}

// ServeDNS implements mdns.Handler.
func (s *Server) ServeDNS(w mdns.ResponseWriter, r *mdns.Msg) {
	if r == nil {
		return
	}
	if r.Opcode != mdns.OpcodeQuery {
		m := new(mdns.Msg)
		m.SetRcode(r, mdns.RcodeNotImplemented)
		_ = w.WriteMsg(m)
		return
	}
	if len(r.Question) != 1 {
		m := new(mdns.Msg)
		m.SetRcode(r, mdns.RcodeFormatError)
		_ = w.WriteMsg(m)
		return
	}
	q := r.Question[0]
	now := s.now()
	domain := NormalizeDomain(q.Name)
	clientIP := remoteIP(w.RemoteAddr())
	dev, known := s.deviceForIP(clientIP, now)
	policyDev := dev
	if !known {
		// Apply default household DNS protection before a device row exists
		// (for example localhost checks or first packets prior to ARP/DHCP).
		policyDev = model.Device{BlockTelemetry: true}
	}
	dec := decision{Action: "allowed", Category: "clean"}
	if domain != "" {
		dec = s.decide(policyDev, domain, now)
	}

	// Browser DoH canary ("use-application-dns.net"): reply NXDOMAIN when the
	// device has telemetry/DNS protection on and no explicit allow override so
	// browsers stay on HomeSnitch's DNS shield instead of bypassing silently.
	if domain == "use-application-dns.net" && policyDev.BlockTelemetry && dec.Category != "override" && policyDev.BypassUntil <= now.Unix() {
		s.totalQueries.Add(1)
		s.blockedQueries.Add(1)
		if known {
			s.enqueueLog(model.DNSLog{
				TS: now.Unix(), DeviceID: dev.ID, Domain: domain,
				QType: qtypeString(q.Qtype), Category: "telemetry", Action: "blocked",
			})
		}
		m := new(mdns.Msg)
		m.SetRcode(r, mdns.RcodeNameError)
		_ = w.WriteMsg(m)
		return
	}

	if dec.Sinkhole {
		s.recordDecision(known, dev, domain, q, dec, now)
		s.writeSinkhole(w, r, q)
		return
	}

	// Encrypted-DNS (DoH/DoT) endpoint lookups that were not sinkholed are a
	// bypass hint: raise it after the reply is on its way.
	if known && domain != "" && s.cfg.OnDoHQuery != nil && (dec.Action == "allowed" || dec.Action == "bypassed") && IsDoHHost(domain) {
		devCopy, dom, act := dev, domain, dec.Action
		go s.cfg.OnDoHQuery(devCopy, dom, act)
	}

	edns := r.IsEdns0()
	doBit := edns != nil && edns.Do()
	var reply *mdns.Msg
	fromCache := false
	if r.RecursionDesired && !doBit {
		if cached, ok := s.cache.Get(domain, q.Qtype, now); ok {
			cached.Id = r.Id
			cached.Response = true
			cached.Question = []mdns.Question{q}
			cached.RecursionDesired = r.RecursionDesired
			reply = cached
			fromCache = true
		}
	}
	if reply == nil {
		var err error
		reply, err = s.exchange(r)
		if err != nil {
			s.recordDecision(known, dev, domain, q, dec, now)
			s.cfg.Logger.Printf("dns: resolve %s %s: %v", domain, qtypeString(q.Qtype), err)
			m := new(mdns.Msg)
			m.SetRcode(r, mdns.RcodeServerFailure)
			_ = w.WriteMsg(m)
			return
		}
		reply.Id = r.Id
	}

	// CNAME Cloaking Guard: if an allowed non-overridden query resolves via a
	// CNAME chain pointing into a blocked tracker/telemetry host, sinkhole it.
	if domain != "" && dec.Action == "allowed" && dec.Category != "override" && policyDev.BypassUntil <= now.Unix() {
		if cloakedTarget, cloakedCat := s.checkCNAMECloak(policyDev, reply, now); cloakedTarget != "" {
			if policyDev.BlockTelemetry || cloakedCat != "telemetry" {
				cloakDec := decision{Action: "blocked", Category: "cname-cloak", Sinkhole: true}
				s.recordDecision(known, dev, domain, q, cloakDec, now)
				if known && s.cfg.OnDNSAnomaly != nil {
					devCopy, dom := dev, domain
					go s.cfg.OnDNSAnomaly(devCopy, dom, "CNAME cloak -> "+cloakedTarget)
				}
				s.writeSinkhole(w, r, q)
				return
			}
		}
	}

	s.recordDecision(known, dev, domain, q, dec, now)
	if !fromCache && r.RecursionDesired && !doBit {
		if ttl := answerTTL(reply, now); ttl > 0 {
			s.cache.Put(domain, q.Qtype, reply, ttl, now)
		}
	}
	if s.cfg.OnResolved != nil && reply.Rcode == mdns.RcodeSuccess && domain != "" {
		s.notifyResolved(domain, reply)
	}
	if known && len(domain) >= 28 && dec.Action == "allowed" && s.cfg.OnDNSAnomaly != nil {
		devCopy, dom := dev, domain
		go s.cfg.OnDNSAnomaly(devCopy, dom, "")
	}
	_ = w.WriteMsg(reply)
}

func (s *Server) recordDecision(known bool, dev model.Device, domain string, q mdns.Question, dec decision, now time.Time) {
	s.totalQueries.Add(1)
	switch dec.Action {
	case "blocked":
		s.blockedQueries.Add(1)
	case "bypassed":
		s.bypassedQueries.Add(1)
	default:
		s.allowedQueries.Add(1)
	}
	if known && domain != "" {
		s.enqueueLog(model.DNSLog{
			TS:       now.Unix(),
			DeviceID: dev.ID,
			Domain:   domain,
			QType:    qtypeString(q.Qtype),
			Category: dec.Category,
			Action:   dec.Action,
		})
	}
}

func (s *Server) checkCNAMECloak(dev model.Device, reply *mdns.Msg, now time.Time) (string, string) {
	if reply == nil {
		return "", ""
	}
	rules := s.lists.Rules()
	var overrides []overrideRule
	loadedOverrides := false
	for _, rr := range reply.Answer {
		cn, ok := rr.(*mdns.CNAME)
		if !ok {
			continue
		}
		target := NormalizeDomain(cn.Target)
		if target == "" {
			continue
		}
		cat, matched := rules.Match(target)
		if !matched {
			continue
		}
		if !loadedOverrides {
			overrides = s.rulesForDevice(dev, now)
			loadedOverrides = true
		}
		if matchOverride(overrides, target) == "allow" {
			continue
		}
		return target, cat
	}
	return "", ""
}

func (s *Server) notifyResolved(domain string, reply *mdns.Msg) {
	for _, rr := range reply.Answer {
		switch v := rr.(type) {
		case *mdns.A:
			if v.A != nil {
				s.cfg.OnResolved(v.A.String(), domain, time.Duration(v.Hdr.Ttl)*time.Second)
			}
		case *mdns.AAAA:
			if v.AAAA != nil {
				s.cfg.OnResolved(v.AAAA.String(), domain, time.Duration(v.Hdr.Ttl)*time.Second)
			}
		}
	}
}

func (s *Server) writeSinkhole(w mdns.ResponseWriter, r *mdns.Msg, q mdns.Question) {
	m := new(mdns.Msg)
	m.SetReply(r)
	m.RecursionAvailable = true
	m.Authoritative = false
	m.Rcode = mdns.RcodeSuccess
	switch q.Qtype {
	case mdns.TypeA:
		m.Answer = append(m.Answer, &mdns.A{
			Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
			A:   net.IPv4zero.To4(),
		})
	case mdns.TypeAAAA:
		m.Answer = append(m.Answer, &mdns.AAAA{
			Hdr:  mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeAAAA, Class: mdns.ClassINET, Ttl: 60},
			AAAA: net.IPv6zero,
		})
	}
	if err := w.WriteMsg(m); err != nil {
		s.cfg.Logger.Printf("dns: write sinkhole reply for %s: %v", q.Name, err)
	}
}
