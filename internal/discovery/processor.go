package discovery

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/homesnitch/homesnitch/internal/model"
)

// ErrCaptureUnsupported is returned when passive AF_PACKET capture is
// attempted on a non-Linux host. Parsing/classification still work anywhere.
var ErrCaptureUnsupported = errors.New("passive AF_PACKET capture requires Linux")

// Handler receives each upserted discovery observation.
type Handler func(ctx context.Context, obs model.DiscoveryObservation) error

type hostState struct {
	obs model.DiscoveryObservation
}

// Processor turns parsed frames into merged per-MAC observations and calls the
// persistence handler. It is transport-independent and fully unit-testable.
type Processor struct {
	mu      sync.Mutex
	handler Handler
	states  map[string]*hostState
	now     func() time.Time
}

// NewProcessor creates a processor. handler may be nil for parsing-only use.
func NewProcessor(handler Handler) *Processor {
	return &Processor{handler: handler, states: map[string]*hostState{}, now: time.Now}
}

// SetClock overrides the clock (tests).
func (p *Processor) SetClock(fn func() time.Time) { p.now = fn }

// ProcessFrame parses frame, merges every signal into per-MAC state, and
// invokes the handler once per touched MAC. It returns the emitted observations.
func (p *Processor) ProcessFrame(ctx context.Context, frame []byte, at time.Time) ([]model.DiscoveryObservation, error) {
	signals := ParseFrame(frame)
	if len(signals) == 0 {
		return nil, nil
	}
	return p.ObserveSignals(ctx, signals, at)
}

// ObserveSignals merges pre-parsed protocol signals (used both by raw Ethernet
// frames and by OS-level ARP/mDNS/SSDP listeners on Windows/Android) into
// per-MAC state and invokes the persistence handler.
func (p *Processor) ObserveSignals(ctx context.Context, signals []Signal, at time.Time) ([]model.DiscoveryObservation, error) {
	if len(signals) == 0 {
		return nil, nil
	}
	if at.IsZero() {
		at = p.now()
	}
	ts := at.Unix()
	touched := map[string]struct{}{}
	var out []model.DiscoveryObservation
	var firstErr error
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, sig := range signals {
		mac := NormalizeMAC(sig.MAC)
		if !IsValidUnicastMAC(mac) {
			continue
		}
		st := p.states[mac]
		if st == nil {
			st = &hostState{obs: model.DiscoveryObservation{MAC: mac, FirstSeen: ts, Vendor: LookupVendor(mac)}}
			p.states[mac] = st
		}
		o := &st.obs
		if sig.IP != "" {
			o.IP = sig.IP
		}
		if sig.Hostname != "" {
			// Prefer the most recent non-empty hostname, but don't replace a
			// descriptive DHCP hostname with a generic mDNS label.
			if o.Hostname == "" || sig.Kind != SignalMDNS || !isGenericMDNSHost(sig.Hostname) {
				o.Hostname = sig.Hostname
			}
		}
		if sig.DHCPFingerprint != "" {
			o.DHCPFingerprint = sig.DHCPFingerprint
		}
		if sig.DHCPVendorClass != "" {
			o.DHCPVendorClass = sig.DHCPVendorClass
		}
		if len(sig.MDNSServices) > 0 {
			o.MDNSServices = MergeServices(o.MDNSServices, sig.MDNSServices)
		}
		if sig.SSDPServer != "" {
			o.SSDPServer = sig.SSDPServer
		}
		if sig.SSDPType != "" {
			o.SSDPType = sig.SSDPType
		}
		if o.Vendor == "" || o.Vendor == "Unknown" {
			o.Vendor = LookupVendor(mac)
		}
		o.LastSeen = ts
		touched[mac] = struct{}{}
	}
	for mac := range touched {
		o := p.states[mac].obs
		c := Classify(o)
		o.PolicyClass = c.Class
		o.DeviceType = c.DeviceType
		o.ClassReason = c.Reason
		out = append(out, o)
		if p.handler != nil {
			if err := p.handler(ctx, o); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return out, firstErr
}

// isGenericMDNSHost reports whether an mDNS host label is less descriptive
// than a DHCP hostname (for example "android" or "esp32").
func isGenericMDNSHost(h string) bool {
	switch h {
	case "android", "iphone", "localhost", "esp32", "esp", "device":
		return true
	}
	return false
}

// Snapshot returns a copy of the current per-MAC observations.
func (p *Processor) Snapshot() map[string]model.DiscoveryObservation {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[string]model.DiscoveryObservation, len(p.states))
	for k, v := range p.states {
		out[k] = v.obs
	}
	return out
}
