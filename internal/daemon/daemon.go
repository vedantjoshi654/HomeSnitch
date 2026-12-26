// Package daemon wires HomeSnitch's subsystems together: storage, discovery,
// the eBPF/TC datapath, DNS, policy, anomaly detection, notifications, and
// the HTTP API.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/homesnitch/homesnitch/internal/anomaly"
	"github.com/homesnitch/homesnitch/internal/api"
	"github.com/homesnitch/homesnitch/internal/config"
	"github.com/homesnitch/homesnitch/internal/discovery"
	"github.com/homesnitch/homesnitch/internal/dns"
	"github.com/homesnitch/homesnitch/internal/ebpf"
	"github.com/homesnitch/homesnitch/internal/enrich"
	"github.com/homesnitch/homesnitch/internal/intercept"
	"github.com/homesnitch/homesnitch/internal/model"
	"github.com/homesnitch/homesnitch/internal/notify"
	"github.com/homesnitch/homesnitch/internal/policy"
	"github.com/homesnitch/homesnitch/internal/storage"
)

// Options configures a Daemon.
type Options struct {
	Config  config.Config
	Version string
	Logger  *log.Logger
}

// Daemon owns all long-running HomeSnitch components.
type Daemon struct {
	cfg     config.Config
	version string
	log     *log.Logger
	start   time.Time

	store    *storage.Store
	dp       ebpf.Datapath
	enricher *enrich.Enricher
	policy   *policy.Engine
	anomaly  *anomaly.Detector
	arpCtrl  *intercept.Controller
	dnsSrv   *dns.Server
	notifier *notify.Telegram
	apiSrv   *api.Server

	iface  string
	hostIP net.IP
	lan    *net.IPNet
	dpErr  error

	dnsMu   sync.RWMutex
	dnsAddr string
	dnsErr  error

	httpMu   sync.RWMutex
	httpAddr string
	httpErr  error
	httpSrv  *http.Server

	appliedPolicies map[string]uint32

	tickMu          sync.Mutex
	lastTickTime    time.Time
	lastTotalDNS    int64
	lastBlockedDNS  int64

	closeOnce sync.Once
	closed    chan struct{}
}

// New opens storage and prepares the kernel datapath (falling back to a safe
// no-op datapath when eBPF is disabled or unavailable).
func New(ctx context.Context, opts Options) (*Daemon, error) {
	cfg := opts.Config
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if err := config.EnsureDataDir(cfg.DataDir); err != nil {
		return nil, err
	}
	store, err := storage.Open(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	d := &Daemon{
		cfg:             cfg,
		version:         opts.Version,
		log:             opts.Logger,
		start:           time.Now(),
		store:           store,
		iface:           cfg.Iface,
		appliedPolicies: map[string]uint32{},
		closed:          make(chan struct{}),
	}
	if d.log == nil {
		d.log = log.New(log.Writer(), "", log.LstdFlags)
	}
	d.resolveNetwork()
	d.dp = d.setupDatapath()
	d.enricher = enrich.Open(cfg.DataDir)
	d.policy = policy.NewEngine(store, time.Now)
	d.anomaly = anomaly.NewDetector(store, d.policy, d.emitAlert, d.onConfigChanged)
	d.arpCtrl = intercept.NewController(intercept.Config{
		Enabled:   cfg.EnableARPIntercept,
		Interface: d.iface,
		HostIP:    d.hostIP,
		Logger:    d.log.Printf,
	})
	d.setupDNS()
	d.notifier = notify.NewTelegram(cfg.TelegramToken, cfg.TelegramChatID)
	if note := d.notifier.Note(); note != "" {
		d.log.Printf("telegram: %s", note)
	}
	d.apiSrv = api.New(api.Deps{
		Store:              store,
		Policy:             d.policy,
		DNS:                d.dnsSrv,
		Notifier:           d.notifier,
		Version:            opts.Version,
		Logger:             d.log,
		Info:               d.Info,
		OnConfigChanged:    d.onConfigChanged,
		EnableARPIntercept: cfg.EnableARPIntercept,
		Now:                time.Now,
	})
	return d, nil
}

// onConfigChanged refreshes DNS caches and pushes effective policy flags to
// the datapath after an API or import mutation.
func (d *Daemon) onConfigChanged(_ context.Context) {
	if d.dnsSrv != nil {
		d.dnsSrv.InvalidateAll()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d.syncPolicies(ctx)
}

// HTTPAddr returns the bound HTTP listen address, or the configured address
// before/without a successful bind.
func (d *Daemon) HTTPAddr() string {
	d.httpMu.RLock()
	addr := d.httpAddr
	d.httpMu.RUnlock()
	if addr != "" {
		return addr
	}
	return d.cfg.HTTPAddr
}

func (d *Daemon) setHTTPState(addr string, err error) {
	d.httpMu.Lock()
	if err != nil {
		d.httpErr = err
	} else {
		d.httpAddr, d.httpErr = addr, nil
	}
	d.httpMu.Unlock()
}

// startHTTP binds the API listener and serves it in the background.
func (d *Daemon) startHTTP() error {
	ln, err := net.Listen("tcp", d.cfg.HTTPAddr)
	if err != nil {
		d.setHTTPState("", err)
		return err
	}
	srv := &http.Server{
		Handler:           d.apiSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	d.httpMu.Lock()
	d.httpSrv = srv
	d.httpAddr = ln.Addr().String()
	d.httpErr = nil
	d.httpMu.Unlock()
	d.log.Printf("HTTP API and dashboard listening on http://%s", ln.Addr().String())
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			d.httpMu.Lock()
			d.httpErr = err
			d.httpMu.Unlock()
			d.log.Printf("http server error: %v", err)
		}
	}()
	return nil
}

// stopHTTP gracefully drains HTTP requests. It is idempotent.
func (d *Daemon) stopHTTP() {
	d.httpMu.Lock()
	srv := d.httpSrv
	d.httpMu.Unlock()
	if srv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, context.Canceled) {
		d.log.Printf("http shutdown: %v", err)
	}
}

// setupDNS constructs the DNS sinkhole server. Binding happens in Run so New
// stays cheap and testable.
func (d *Daemon) setupDNS() {
	upstreams, err := config.Upstreams(d.cfg.UpstreamDNS)
	if err != nil {
		d.dnsErr = err
		d.log.Printf("dns: invalid upstream configuration: %v", err)
		return
	}
	srv, err := dns.NewServer(dns.Config{
		ListenAddr:      d.cfg.DNSAddr,
		DataDir:         d.cfg.DataDir,
		Upstreams:       upstreams,
		FetchEnabled:    !d.cfg.NoListFetch,
		RefreshInterval: time.Duration(d.cfg.ListRefreshHours) * time.Hour,
		Logger:          d.log,
		EffectiveFlags:  func(dev model.Device) uint32 { return d.effectiveFlags(dev, time.Now()) },
		OnDoHQuery:      d.handleDoHQuery,
		OnDNSAnomaly: func(dev model.Device, domain, reason string) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if reason == "" {
				if d.anomaly != nil {
					d.anomaly.InspectDNSDomain(ctx, dev, domain, time.Now())
				}
				return
			}
			d.emitAlert(ctx, model.Alert{
				DeviceID:  dev.ID,
				AlertType: model.AlertDNSAnomaly,
				Severity:  "warning",
				Title:     "Suspicious DNS resolution blocked",
				PlainMessage: fmt.Sprintf("%s tried to reach %s (%s), which resolved to a blocked tracker.",
					dev.Name(), domain, reason),
				Metadata: map[string]any{"domain": domain, "reason": reason},
			})
		},
		OnResolved: func(ip, domain string, ttl time.Duration) {
			if d.enricher != nil {
				d.enricher.RecordResolvedIP(ip, domain, ttl)
			}
		},
	}, d.store)
	if err != nil {
		d.dnsErr = err
		d.log.Printf("dns: initialize server: %v", err)
		return
	}
	d.dnsSrv = srv
}

// DNSAddr returns the bound DNS listen address, or the configured address
// before/without a successful bind.
func (d *Daemon) DNSAddr() string {
	d.dnsMu.RLock()
	addr := d.dnsAddr
	d.dnsMu.RUnlock()
	if addr != "" {
		return addr
	}
	return d.cfg.DNSAddr
}

// DNSListening reports whether the DNS sinkhole bound its sockets.
func (d *Daemon) DNSListening() bool {
	d.dnsMu.RLock()
	defer d.dnsMu.RUnlock()
	return d.dnsAddr != "" && d.dnsErr == nil
}

// DNSError returns the last DNS startup error, if any.
func (d *Daemon) DNSError() error {
	d.dnsMu.RLock()
	defer d.dnsMu.RUnlock()
	return d.dnsErr
}

// DNSServer exposes the DNS server (used by the API and tests).
func (d *Daemon) DNSServer() *dns.Server { return d.dnsSrv }

func (d *Daemon) setDNSState(addr string, err error) {
	d.dnsMu.Lock()
	d.dnsAddr = addr
	d.dnsErr = err
	d.dnsMu.Unlock()
}

// stopDNS shuts the DNS server down and drains pending DNS log rows. It is
// idempotent and safe to call even if the server never started.
func (d *Daemon) stopDNS() {
	if d.dnsSrv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := d.dnsSrv.Shutdown(ctx); err != nil && !errors.Is(err, context.Canceled) {
		d.log.Printf("dns shutdown: %v", err)
	}
}

// resolveNetwork determines the host IPv4 address and LAN subnet for the
// configured interface. Errors are non-fatal: the daemon can still run DNS,
// discovery, and the API without a kernel datapath.
func (d *Daemon) resolveNetwork() {
	hosts, err := config.DetectHostIPs(d.iface)
	if err != nil {
		d.log.Printf("network: interface %q not usable: %v", d.iface, err)
	}
	for _, ip := range hosts {
		if v4 := ip.To4(); v4 != nil && !v4.IsLoopback() {
			d.hostIP = v4
			break
		}
	}
	if d.hostIP == nil && len(hosts) > 0 {
		d.hostIP = hosts[0].To4()
	}
	if subnet := config.PrimarySubnet(d.iface); subnet != nil {
		masked := &net.IPNet{IP: subnet.IP.Mask(subnet.Mask), Mask: subnet.Mask}
		d.lan = masked
	}
}

func (d *Daemon) setupDatapath() ebpf.Datapath {
	if d.cfg.NoEBPF {
		d.dpErr = errors.New("eBPF disabled by --no-ebpf")
		d.log.Printf("eBPF datapath disabled (--no-ebpf); running without kernel enforcement")
		return ebpf.NewNoopDatapath()
	}
	if d.hostIP == nil {
		d.dpErr = errors.New("no IPv4 address on interface")
		d.log.Printf("eBPF datapath unavailable: %v; running without kernel enforcement", d.dpErr)
		return ebpf.NewNoopDatapath()
	}
	dpCfg := ebpf.Config{
		Interface:     d.iface,
		HostIP:        d.hostIP,
		HTTPPort:      portOf(d.cfg.HTTPAddr, 8080),
		FlushInterval: 5 * time.Second,
	}
	if d.lan != nil {
		dpCfg.LANBase = d.lan.IP
		dpCfg.LANMask = d.lan.Mask
	}
	mgr, err := ebpf.NewManager(dpCfg)
	if err != nil {
		d.dpErr = err
		if mgr != nil {
			_ = mgr.Close()
		}
		d.log.Printf("eBPF datapath unavailable: %v; running without kernel enforcement (DNS/policy/API still active)", err)
		return ebpf.NewNoopDatapath()
	}
	d.log.Printf("eBPF/TC datapath attached on %s (host=%s lan=%v)", d.iface, d.hostIP, d.lan)
	return mgr
}

func portOf(addr string, def uint16) uint16 {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return def
	}
	var n int
	if _, err := fmt.Sscanf(p, "%d", &n); err != nil || n <= 0 || n > 65535 {
		return def
	}
	return uint16(n)
}

// datapathMode reports the active packet inspection backend ("ebpf", "wfp+npcap", "iphelper", or "dns-only").
func (d *Daemon) datapathMode() string {
	if d.dp != nil {
		if m, ok := d.dp.(interface{ Mode() string }); ok && m.Mode() != "" {
			return m.Mode()
		}
		if d.dp.Attached() {
			return "ebpf"
		}
	}
	return "dns-only"
}

// Store exposes the daemon's storage (used by API handlers and tests).
func (d *Daemon) Store() *storage.Store { return d.store }

// Datapath exposes the active datapath.
func (d *Daemon) Datapath() ebpf.Datapath { return d.dp }

// Info returns read-only runtime details for the API.
func (d *Daemon) Info() map[string]any {
	info := map[string]any{
		"version":               d.version,
		"interface":             d.iface,
		"host_ip":               "",
		"lan_subnet":            "",
		"ebpf_active":           d.dp.Attached(),
		"ebpf_attached":         d.dp.Attached(),
		"datapath_mode":         d.datapathMode(),
		"arp_intercept_enabled": d.cfg.EnableARPIntercept,
		"uptime_seconds":        int64(time.Since(d.start).Seconds()),
		"dns_addr":              d.DNSAddr(),
		"dns_listening":         d.DNSListening(),
		"http_addr":             d.HTTPAddr(),
		"telegram_configured":   d.notifier != nil && d.notifier.Enabled(),
	}
	if err := d.DNSError(); err != nil {
		info["dns_error"] = err.Error()
	}
	if d.enricher != nil {
		info["geoip"] = d.enricher.Status()
	}
	if d.dnsSrv != nil {
		info["dns_stats"] = d.dnsSrv.Stats()
	}
	if d.hostIP != nil {
		info["host_ip"] = d.hostIP.String()
	}
	if d.lan != nil {
		info["lan_subnet"] = d.lan.String()
	}
	if err := d.dp.LastError(); err != nil {
		info["ebpf_error"] = err.Error()
	} else if d.dpErr != nil {
		info["ebpf_error"] = d.dpErr.Error()
	}
	return info
}

// Run starts all subsystems and blocks until ctx is cancelled.
func (d *Daemon) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	runCtx, stopRun := context.WithCancel(ctx)
	defer stopRun()
	d.resolveNetwork()
	if err := d.policy.Reload(runCtx); err != nil && runCtx.Err() == nil {
		d.log.Printf("policy: load schedules: %v", err)
	}

	if d.notifier != nil && d.notifier.Enabled() {
		d.notifier.Start(runCtx)
		defer d.notifier.Stop()
	}

	// Start the DNS sinkhole. A bind failure is not fatal: discovery, policy
	// sync, and the API still run and the dashboard surfaces dns_error.
	if d.dnsSrv != nil {
		if err := d.dnsSrv.Start(runCtx); err != nil {
			d.setDNSState("", err)
			d.log.Printf("DNS sinkhole unavailable on %s: %v (API/policy still active)", d.cfg.DNSAddr, err)
		} else {
			d.setDNSState(d.dnsSrv.Addr(), nil)
			d.log.Printf("DNS sinkhole listening on %s (upstreams: %s, rules: %d, fetch: %v)",
				d.cfg.DNSAddr, d.cfg.UpstreamDNS, d.dnsSrv.Rules().Count(), !d.cfg.NoListFetch)
		}
	}
	defer d.stopDNS()

	if d.apiSrv != nil {
		if err := d.startHTTP(); err != nil {
			d.log.Printf("HTTP API unavailable on %s: %v (DNS and policy still active)", d.cfg.HTTPAddr, err)
		}
	}
	defer d.stopHTTP()

	sniffer := discovery.NewSniffer(d.cfg.Iface, d.newDiscoveryHandler(), d.log.Printf)
	runErr := make(chan error, 1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := sniffer.Run(runCtx); err != nil {
			if errors.Is(err, discovery.ErrCaptureUnsupported) {
				d.log.Printf("passive capture unavailable on this platform: %v", err)
				return
			}
			if runCtx.Err() == nil {
				select {
				case runErr <- fmt.Errorf("discovery: %w", err):
				default:
				}
			}
		}
	}()
	defer func() {
		stopRun()
		sniffer.Cleanup()
		wg.Wait()
	}()

	// Log fatal DNS serve-loop errors without taking the daemon down.
	if d.dnsSrv != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-runCtx.Done():
					return
				case err, ok := <-d.dnsSrv.Errors():
					if !ok {
						return
					}
					d.log.Printf("dns server error: %v", err)
				}
			}
		}()
	}

	// Event loop for ring-buffer security events.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-runCtx.Done():
				return
			case ev, ok := <-d.dp.Events():
				if !ok {
					return
				}
				d.handleKernelEvent(runCtx, ev)
			}
		}
	}()

	// Initial policy sync and rollup, then periodic ticks.
	d.syncPolicies(runCtx)
	d.runRollup(runCtx)
	wg.Add(1)
	go func() {
		defer wg.Done()
		flush := time.NewTicker(5 * time.Second)
		policy := time.NewTicker(10 * time.Second)
		anomalyTick := time.NewTicker(60 * time.Second)
		rollup := time.NewTicker(10 * time.Minute)
		defer flush.Stop()
		defer policy.Stop()
		defer anomalyTick.Stop()
		defer rollup.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-flush.C:
				err := d.flushTraffic(runCtx, time.Now())
				if err != nil && runCtx.Err() == nil && !errors.Is(err, ebpf.ErrUnsupported) {
					d.log.Printf("traffic flush: %v", err)
				}
			case <-policy.C:
				d.syncPolicies(runCtx)
			case <-anomalyTick.C:
				if d.anomaly != nil {
					if err := d.anomaly.EvaluatePeriodic(runCtx, time.Now()); err != nil && runCtx.Err() == nil {
						d.log.Printf("anomaly evaluate: %v", err)
					}
				}
			case <-rollup.C:
				d.runRollup(runCtx)
			}
		}
	}()

	// DNS server shutdown happens in the deferred stopDNS; storage stays open
	// until Close so pending DNS log rows can be flushed.

	select {
	case <-ctx.Done():
		d.log.Printf("shutdown requested")
		stopRun()
		sniffer.Cleanup()
		wg.Wait()
		return nil
	case err := <-runErr:
		stopRun()
		sniffer.Cleanup()
		wg.Wait()
		return err
	}
}

// Close releases the datapath and storage. It is safe to call more than once.
func (d *Daemon) Close() error {
	var firstErr error
	d.closeOnce.Do(func() {
		close(d.closed)
		if d.arpCtrl != nil {
			if err := d.arpCtrl.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if d.apiSrv != nil {
			d.apiSrv.Close()
		}
		d.stopHTTP()
		d.stopDNS()
		if d.notifier != nil {
			d.notifier.Stop()
		}
		if d.dp != nil {
			if err := d.dp.Close(); err != nil {
				firstErr = err
			}
		}
		if d.enricher != nil {
			if err := d.enricher.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if d.store != nil {
			if err := d.store.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	})
	return firstErr
}

func (d *Daemon) runRollup(ctx context.Context) {
	res, err := d.store.RollupAndPrune(ctx, time.Now().Unix())
	if err != nil {
		if ctx.Err() == nil {
			d.log.Printf("rollup/prune: %v", err)
		}
		return
	}
	if res.TrafficPruned > 0 || res.DNSPruned > 0 || res.AlertsPruned > 0 {
		d.log.Printf("rollup/prune: hourly=%d traffic_pruned=%d dns_pruned=%d alerts_pruned=%d",
			res.HourlyRows, res.TrafficPruned, res.DNSPruned, res.AlertsPruned)
	}
}

// syncPolicies pushes each device's effective eBPF flags to the kernel map,
// keyed by current IP. Policies for IPs that are no longer assigned to a
// device are removed so a recycled DHCP address never inherits old rules.
func (d *Daemon) syncPolicies(ctx context.Context) {
	if err := d.policy.Reload(ctx); err != nil && ctx.Err() == nil {
		d.log.Printf("policy: reload schedules: %v", err)
	}
	devices, err := d.store.ListDevices(ctx)
	if err != nil {
		if ctx.Err() == nil {
			d.log.Printf("policy sync: list devices: %v", err)
		}
		return
	}
	hostIP := ""
	if d.hostIP != nil {
		hostIP = d.hostIP.String()
	}
	desired := make(map[string]uint32, len(devices))
	for _, dev := range devices {
		if dev.CurrentIP == "" || dev.CurrentIP == hostIP {
			continue
		}
		desired[dev.CurrentIP] = d.effectiveFlags(dev, time.Now())
	}
	for ip, flags := range desired {
		if old, ok := d.appliedPolicies[ip]; ok && old == flags {
			continue
		}
		if err := d.dp.SetPolicy(ip, flags); err != nil {
			if !errors.Is(err, ebpf.ErrUnsupported) && ctx.Err() == nil {
				d.log.Printf("policy sync: set %s flags=0x%x: %v", ip, flags, err)
			}
			continue
		}
		d.appliedPolicies[ip] = flags
	}
	for ip := range d.appliedPolicies {
		if _, ok := desired[ip]; ok {
			continue
		}
		if err := d.dp.DeletePolicy(ip); err != nil && !errors.Is(err, ebpf.ErrUnsupported) && ctx.Err() == nil {
			d.log.Printf("policy sync: clear %s: %v", ip, err)
		}
		delete(d.appliedPolicies, ip)
	}
	if d.arpCtrl != nil {
		if err := d.arpCtrl.SyncDevices(ctx, devices); err != nil && ctx.Err() == nil {
			d.log.Printf("arp intercept sync: %v", err)
		}
	}
}

// effectiveFlags is manual flags plus any active schedule restrictions.
func (d *Daemon) effectiveFlags(dev model.Device, now time.Time) uint32 {
	if d.policy == nil {
		return dev.ComputeManualFlags()
	}
	return d.policy.EffectiveFlags(dev, now)
}

// flushTraffic drains kernel counters, attributes flows to devices, enriches
// destinations, persists 5-minute aggregates, and broadcasts a live 5-second
// traffic_tick event over WebSocket.
func (d *Daemon) flushTraffic(ctx context.Context, now time.Time) error {
	deltas, err := d.dp.DrainTraffic(now)
	if err != nil && !errors.Is(err, ebpf.ErrUnsupported) {
		return err
	}
	var totalOut, totalIn, totalPkts int64
	activeFlows := len(deltas)
	if len(deltas) > 0 {
		devices, devErr := d.store.ListDevices(ctx)
		if devErr != nil {
			return devErr
		}
		byIP := make(map[string]model.Device, len(devices))
		for _, dev := range devices {
			if dev.CurrentIP != "" {
				byIP[dev.CurrentIP] = dev
			}
		}
		bucket := storage.FloorBucket(now.Unix())
		records := make([]model.TrafficRecord, 0, len(deltas))
		for _, dl := range deltas {
			dev, ok := byIP[dl.DeviceIP]
			if !ok {
				continue
			}
			if dl.RemoteIP == "" || dl.RemoteIP == dl.DeviceIP {
				continue
			}
			rec := model.TrafficRecord{
				BucketTS: bucket,
				DeviceID: dev.ID,
				DstIP:    dl.RemoteIP,
				DstPort:  int(dl.DstPort),
				Proto:    dl.Proto,
				Packets:  dl.Packets,
			}
			if dl.Dir == 1 {
				rec.BytesOut = dl.Bytes
				totalOut += dl.Bytes
			} else {
				rec.BytesIn = dl.Bytes
				totalIn += dl.Bytes
			}
			totalPkts += dl.Packets
			d.enrichTraffic(&rec)
			records = append(records, rec)
			if d.anomaly != nil && rec.BytesOut > 0 {
				d.anomaly.RecordFlowSample(ctx, dev, rec.DstIP, rec.DstPort, now)
			}
			// Direct DNS-over-TLS (853) or plain DNS (53) flows to the internet
			// mean the device is not using HomeSnitch's resolver.
			if rec.DstPort == 853 || rec.DstPort == 53 {
				channel := "plain-dns"
				label := "plain DNS"
				if rec.DstPort == 853 {
					channel = "dot"
					label = "DNS-over-TLS"
				}
				d.emitExternalDNSAlert(ctx, dev,
					fmt.Sprintf("sent %s traffic directly to %s:%d instead of asking HomeSnitch", label, rec.DstIP, rec.DstPort),
					map[string]any{"dst_ip": rec.DstIP, "dst_port": rec.DstPort, "proto": rec.Proto, "channel": channel})
			}
		}
		if len(records) > 0 {
			if err := d.store.UpsertTrafficBatch(ctx, records); err != nil {
				return err
			}
		}
	}
	d.publishTrafficTick(now, totalOut, totalIn, totalPkts, activeFlows)
	return err
}

func (d *Daemon) publishTrafficTick(now time.Time, outBytes, inBytes, pkts int64, activeFlows int) {
	if d.apiSrv == nil {
		return
	}
	var totalDNS, blockedDNS int64
	if d.dnsSrv != nil {
		st := d.dnsSrv.Stats()
		totalDNS = st.TotalQueries
		blockedDNS = st.Blocked
	}
	d.tickMu.Lock()
	dt := 5.0
	if !d.lastTickTime.IsZero() {
		if sec := now.Sub(d.lastTickTime).Seconds(); sec >= 0.5 && sec <= 60 {
			dt = sec
		}
	}
	d.lastTickTime = now
	dTotal := totalDNS - d.lastTotalDNS
	if dTotal < 0 {
		dTotal = 0
	}
	dBlocked := blockedDNS - d.lastBlockedDNS
	if dBlocked < 0 {
		dBlocked = 0
	}
	d.lastTotalDNS = totalDNS
	d.lastBlockedDNS = blockedDNS
	d.tickMu.Unlock()

	d.apiSrv.PublishTrafficTick(model.TrafficTick{
		TS:              now.Unix(),
		BytesOutPerSec:  int64(float64(outBytes) / dt),
		BytesInPerSec:   int64(float64(inBytes) / dt),
		PacketsPerSec:   int64(float64(pkts) / dt),
		BytesOutDelta:   outBytes,
		BytesInDelta:    inBytes,
		ActiveFlows:     activeFlows,
		BlockedDNSDelta: dBlocked,
		TotalDNSDelta:   dTotal,
	})
}

// enrichTraffic adds GeoIP/ASN context from the optional .mmdb databases plus
// any recently resolved domain name for the destination IP.
func (d *Daemon) enrichTraffic(rec *model.TrafficRecord) {
	if d.enricher == nil {
		if ip := net.ParseIP(rec.DstIP); ip != nil && ip.IsPrivate() {
			rec.Country = "LAN"
			rec.ASNOrg = "Local network"
		}
		return
	}
	country, org := d.enricher.Lookup(rec.DstIP)
	if country != "" {
		rec.Country = country
	}
	if org != "" {
		rec.ASNOrg = org
	}
	if rec.DomainHint == "" && country != "LAN" {
		rec.DomainHint = d.enricher.LookupDomain(rec.DstIP)
	}
}

// handleKernelEvent turns ring-buffer events into persisted, de-duplicated
// alerts. The lateral-scan aggregator lives in the anomaly engine.
func (d *Daemon) handleKernelEvent(ctx context.Context, ev ebpf.Event) {
	device, err := d.store.GetDeviceByIP(ctx, ev.DeviceIP)
	if err != nil {
		return
	}
	switch ev.Type {
	case ebpf.EventExternalDNS:
		channel := "plain-dns"
		if ev.DstPort == 853 {
			channel = "dot"
		}
		d.emitExternalDNSAlert(ctx, device,
			fmt.Sprintf("sent a DNS query directly to %s:%d instead of using HomeSnitch", ev.DstIP, ev.DstPort),
			map[string]any{"dst_ip": ev.DstIP, "dst_port": ev.DstPort, "proto": ebpf.ProtoName(ev.Proto), "channel": channel})
	case ebpf.EventBlockedWAN:
		d.log.Printf("kernel event: blocked WAN packet from %s to %s:%d", device.Name(), ev.DstIP, ev.DstPort)
	case ebpf.EventLateralProbe:
		if d.anomaly != nil {
			d.anomaly.RecordLateralProbe(ctx, device, ev.DstIP, ev.DstPort, ev.TS)
		}
		d.log.Printf("kernel event: lateral probe from %s to %s:%d", device.Name(), ev.DstIP, ev.DstPort)
	}
}

// handleDoHQuery is called by the DNS server when a known DoH/DoT endpoint
// hostname was resolved for a device. It raises the same external-DNS alert
// (rate-limited to one per device per hour).
func (d *Daemon) handleDoHQuery(dev model.Device, domain, action string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	d.emitExternalDNSAlert(ctx, dev,
		fmt.Sprintf("looked up %s, a well-known encrypted DNS (DoH/DoT) endpoint", domain),
		map[string]any{"domain": domain, "dns_action": action, "channel": "doh"})
}

// emitExternalDNSAlert persists an external-DNS alert at most once per device
// per hour.
func (d *Daemon) emitExternalDNSAlert(ctx context.Context, dev model.Device, reason string, meta map[string]any) {
	if ctx.Err() != nil {
		return
	}
	now := time.Now().Unix()
	recent, err := d.store.HasAlertSince(ctx, dev.ID, model.AlertExternalDNS, now-3600)
	if err == nil && recent {
		return
	}
	if meta == nil {
		meta = map[string]any{}
	}
	meta["reason"] = reason
	if _, ok := meta["channel"]; !ok {
		meta["channel"] = "plain-dns"
	}
	d.emitAlert(ctx, model.Alert{
		DeviceID:  dev.ID,
		AlertType: model.AlertExternalDNS,
		Severity:  "warning",
		Title:     "Device tried to bypass HomeSnitch DNS",
		PlainMessage: fmt.Sprintf("%s (%s) %s. HomeSnitch's DNS filtering only works while the device uses HomeSnitch as its resolver; if this keeps happening, consider quarantining the device.",
			dev.Name(), dev.CurrentIP, reason),
		Metadata: meta,
	})
}

// emitAlert persists an alert, broadcasts it, and notifies configured channels
// (broadcast/notify hooks are attached by later phases).
func (d *Daemon) emitAlert(ctx context.Context, a model.Alert) {
	if a.TS == 0 {
		a.TS = time.Now().Unix()
	}
	id, err := d.store.InsertAlert(ctx, a)
	if err != nil {
		if ctx.Err() == nil {
			d.log.Printf("insert alert: %v", err)
		}
		return
	}
	a.ID = id
	d.alertHooks(a)
}

// alertHooks logs, broadcasts, and notifies configured channels for a newly
// persisted alert.
func (d *Daemon) alertHooks(a model.Alert) {
	d.log.Printf("ALERT [%s] %s: %s", a.Severity, a.Title, a.PlainMessage)
	if d.apiSrv != nil {
		d.apiSrv.PublishAlert(a)
	}
	if d.notifier != nil && d.notifier.Enabled() {
		d.notifier.EnqueueAlert(a)
	}
}

// newDiscoveryHandler upserts observations and emits new-device and
// randomized-MAC merge-suggestion alerts.
func (d *Daemon) newDiscoveryHandler() discovery.Handler {
	var mu sync.Mutex
	recentMerge := map[string]time.Time{}
	return func(ctx context.Context, obs model.DiscoveryObservation) error {
		dev, created, err := d.store.UpsertDiscovered(ctx, obs)
		if err != nil {
			return err
		}
		if d.dnsSrv != nil && obs.IP != "" {
			// A new or moved device must be attributed immediately by DNS.
			d.dnsSrv.InvalidateIP(obs.IP)
		}
		if created {
			d.log.Printf("new device: %s %s (%s, class %s, vendor %s, type %s)", dev.ID, dev.CurrentIP, dev.PrimaryMAC, dev.PolicyClass, dev.Vendor, dev.DeviceType)
			msg := fmt.Sprintf("A new device joined your network: %s (%s, %s). It was placed in Class %s until you confirm what it is.",
				dev.Name(), dev.CurrentIP, dev.PrimaryMAC, dev.PolicyClass)
			d.emitAlert(ctx, model.Alert{
				DeviceID: dev.ID, AlertType: model.AlertNewDevice, Severity: "info",
				Title: "New device joined", PlainMessage: msg,
				Metadata: map[string]any{"mac": dev.PrimaryMAC, "ip": dev.CurrentIP, "vendor": dev.Vendor, "policy_class": dev.PolicyClass},
			})
			return nil
		}
		if !discovery.IsLocallyAdministered(obs.MAC) || obs.DHCPFingerprint == "" {
			return nil
		}
		mu.Lock()
		last := recentMerge[obs.MAC]
		if time.Since(last) < 12*time.Hour {
			mu.Unlock()
			return nil
		}
		recentMerge[obs.MAC] = time.Now()
		mu.Unlock()
		all, err := d.store.ListDevices(ctx)
		if err != nil {
			return nil
		}
		var others []model.Device
		for _, other := range all {
			if other.ID != dev.ID {
				others = append(others, other)
			}
		}
		sort.Slice(others, func(i, j int) bool { return others[i].LastSeen > others[j].LastSeen })
		if sug := discovery.SuggestMerge(obs, others, time.Now().Unix()); sug != nil {
			var primary model.Device
			for _, other := range others {
				if other.ID == sug.PrimaryID {
					primary = other
					break
				}
			}
			msg := fmt.Sprintf("%s looks like it may be the same physical device as %s (same DHCP fingerprint and hostname/network services). Review and merge only if you recognize it.",
				dev.Name(), primary.Name())
			d.emitAlert(ctx, model.Alert{
				DeviceID: dev.ID, AlertType: model.AlertMergeSuggest, Severity: "info",
				Title: "Possible randomized MAC match", PlainMessage: msg,
				Metadata: map[string]any{"primary_device_id": primary.ID, "primary_mac": primary.PrimaryMAC, "score": sug.Score, "reason": sug.Reason},
			})
			d.log.Printf("merge suggestion: %s (%s) -> %s (%s), score %.2f", dev.Name(), dev.PrimaryMAC, primary.Name(), primary.PrimaryMAC, sug.Score)
		}
		return nil
	}
}
