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
	"sort"
	"sync"
	"time"

	"github.com/homesnitch/homesnitch/internal/config"
	"github.com/homesnitch/homesnitch/internal/discovery"
	"github.com/homesnitch/homesnitch/internal/dns"
	"github.com/homesnitch/homesnitch/internal/ebpf"
	"github.com/homesnitch/homesnitch/internal/enrich"
	"github.com/homesnitch/homesnitch/internal/model"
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
	dnsSrv   *dns.Server

	iface  string
	hostIP net.IP
	lan    *net.IPNet
	dpErr  error

	dnsMu   sync.RWMutex
	dnsAddr string
	dnsErr  error

	appliedPolicies map[string]uint32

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
	d.setupDNS()
	return d, nil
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
		"arp_intercept_enabled": d.cfg.EnableARPIntercept,
		"uptime_seconds":        int64(time.Since(d.start).Seconds()),
		"dns_addr":              d.DNSAddr(),
		"dns_listening":         d.DNSListening(),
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
	go func() {
		flush := time.NewTicker(5 * time.Second)
		policy := time.NewTicker(10 * time.Second)
		rollup := time.NewTicker(10 * time.Minute)
		defer flush.Stop()
		defer policy.Stop()
		defer rollup.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-flush.C:
				if err := d.flushTraffic(runCtx, time.Now()); err != nil && runCtx.Err() == nil {
					if !errors.Is(err, ebpf.ErrUnsupported) {
						d.log.Printf("traffic flush: %v", err)
					}
				}
			case <-policy.C:
				d.syncPolicies(runCtx)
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
		d.stopDNS()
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
}

// effectiveFlags is manual flags plus any active schedule restrictions.
func (d *Daemon) effectiveFlags(dev model.Device, now time.Time) uint32 {
	if d.policy == nil {
		return dev.ComputeManualFlags()
	}
	return d.policy.EffectiveFlags(dev, now)
}

// flushTraffic drains kernel counters, attributes flows to devices, enriches
// destinations, and persists 5-minute aggregates.
func (d *Daemon) flushTraffic(ctx context.Context, now time.Time) error {
	deltas, err := d.dp.DrainTraffic(now)
	if err != nil {
		return err
	}
	if len(deltas) == 0 {
		return nil
	}
	devices, err := d.store.ListDevices(ctx)
	if err != nil {
		return err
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
			// Flow from/to an IP that is not (or no longer) a discovered LAN
			// device. It is not attributed to anyone.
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
		} else {
			rec.BytesIn = dl.Bytes
		}
		d.enrichTraffic(&rec)
		records = append(records, rec)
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
	if len(records) == 0 {
		return nil
	}
	return d.store.UpsertTrafficBatch(ctx, records)
}

// enrichTraffic adds GeoIP/ASN context from the optional .mmdb databases.
// Private addresses resolve to ("LAN", "Local network"); public addresses
// missing from the databases stay empty so storage records its explicit
// "Unresolved (Add GeoLite2 .mmdb)" marker.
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

// alertHooks is replaced/extended when the API hub and notifier are wired in.
func (d *Daemon) alertHooks(a model.Alert) {
	d.log.Printf("ALERT [%s] %s: %s", a.Severity, a.Title, a.PlainMessage)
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
