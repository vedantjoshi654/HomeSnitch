//go:build linux

package ebpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Manager owns the loaded BPF collection, TC filters, and ring-buffer reader.
type Manager struct {
	cfg Config

	objs   *firewallObjects
	reader *ringbuf.Reader

	events chan Event
	stop   chan struct{}
	wg     sync.WaitGroup

	mu       sync.Mutex
	prev     map[firewallFlowKey]firewallFlowStats
	attached bool
	closed   bool
	lastErr  error

	closeOnce sync.Once
}

// ErrUnsupported is returned when a kernel feature is unavailable.
var ErrUnsupported = errors.New("eBPF datapath unsupported on this platform")

// NewManager cleans stale HomeSnitch filters, loads the BPF objects, attaches
// clsact ingress/egress classifiers, and starts the ring-buffer reader.
// Any failure after attachment rolls the attachment back before returning.
func NewManager(cfg Config) (_ *Manager, err error) {
	if cfg.Interface == "" {
		return nil, errors.New("ebpf: interface is required")
	}
	if cfg.HostIP == nil || cfg.HostIP.To4() == nil {
		return nil, errors.New("ebpf: host IPv4 is required")
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = 5 * time.Second
	}
	if err := CleanupStaleFilters(cfg.Interface); err != nil {
		return nil, fmt.Errorf("ebpf: clean stale filters: %w", err)
	}
	objs := new(firewallObjects)
	if err := loadFirewallObjects(objs, nil); err != nil {
		return nil, fmt.Errorf("ebpf: load objects (need CAP_BPF/CAP_NET_ADMIN and kernel >= 5.8 with BTF): %w", err)
	}
	m := &Manager{
		cfg:    cfg,
		objs:   objs,
		events: make(chan Event, 256),
		stop:   make(chan struct{}),
		prev:   map[firewallFlowKey]firewallFlowStats{},
	}
	defer func() {
		if err != nil {
			_ = m.Close()
		}
	}()
	if err := m.writeConfigMap(); err != nil {
		return nil, fmt.Errorf("ebpf: init config_map: %w", err)
	}
	if err := m.writeDoHMap(); err != nil {
		return nil, fmt.Errorf("ebpf: init doh_ip_map: %w", err)
	}
	reader, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		return nil, fmt.Errorf("ebpf: open ring buffer: %w", err)
	}
	m.reader = reader

	link, err := netlink.LinkByName(cfg.Interface)
	if err != nil {
		return nil, fmt.Errorf("ebpf: lookup interface %q: %w", cfg.Interface, err)
	}
	if err := ensureClsact(link); err != nil {
		return nil, fmt.Errorf("ebpf: ensure clsact qdisc: %w", err)
	}
	if err := attachFilter(link, netlink.HANDLE_MIN_INGRESS, objs.TcIngress, IngressFilterName); err != nil {
		return nil, fmt.Errorf("ebpf: attach ingress: %w", err)
	}
	if err := attachFilter(link, netlink.HANDLE_MIN_EGRESS, objs.TcEgress, EgressFilterName); err != nil {
		// Roll back the ingress filter before returning.
		_ = deleteNamedFilter(link, netlink.HANDLE_MIN_INGRESS, IngressFilterName)
		return nil, fmt.Errorf("ebpf: attach egress: %w", err)
	}
	m.attached = true
	m.wg.Add(1)
	go m.readEvents()
	return m, nil
}

func ensureClsact(link netlink.Link) error {
	qdisc := &netlink.Clsact{QdiscAttrs: netlink.QdiscAttrs{
		LinkIndex: link.Attrs().Index,
		Handle:    netlink.HANDLE_CLSACT,
		Parent:    netlink.HANDLE_CLSACT,
	}}
	err := netlink.QdiscAdd(qdisc)
	if err == nil || errors.Is(err, unix.EEXIST) || errors.Is(err, unix.EINVAL) || strings.Contains(strings.ToLower(err.Error()), "file exists") {
		return nil
	}
	// Some kernels report a generic error when clsact already exists; verify
	// by listing qdiscs before treating the error as fatal.
	qdiscs, listErr := netlink.QdiscList(link)
	if listErr == nil {
		for _, q := range qdiscs {
			if q.Attrs().Handle == netlink.HANDLE_CLSACT {
				return nil
			}
		}
	}
	return err
}

func attachFilter(link netlink.Link, parent uint32, prog *ebpf.Program, name string) error {
	filter := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: link.Attrs().Index,
			Handle:    1,
			Parent:    parent,
			Priority:  FilterPriority,
			Protocol:  unix.ETH_P_ALL,
		},
		Fd:           prog.FD(),
		Name:         name,
		DirectAction: true,
	}
	return netlink.FilterAdd(filter)
}

func deleteNamedFilter(link netlink.Link, parent uint32, name string) error {
	filters, err := netlink.FilterList(link, parent)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EINVAL) {
			return nil
		}
		return err
	}
	var firstErr error
	for _, f := range filters {
		bf, ok := f.(*netlink.BpfFilter)
		if !ok || bf.Name != name {
			continue
		}
		if err := netlink.FilterDel(f); err != nil && !errors.Is(err, unix.ENOENT) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// CleanupStaleFilters removes homesnitch_ingress and homesnitch_egress filters
// left behind by an unclean shutdown. It is safe to call when no interface or
// filter exists only if iface is valid; a missing interface returns an error.
func CleanupStaleFilters(iface string) error {
	if iface == "" {
		return errors.New("interface is required")
	}
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return err
	}
	var firstErr error
	for _, x := range []struct {
		parent uint32
		name   string
	}{
		{netlink.HANDLE_MIN_INGRESS, IngressFilterName},
		{netlink.HANDLE_MIN_EGRESS, EgressFilterName},
	} {
		if err := deleteNamedFilter(link, x.parent, x.name); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (m *Manager) localEndpoints(src, dst uint32) (srcLocal, dstLocal bool) {
	if len(m.cfg.LANMask) != 4 || m.cfg.LANBase == nil {
		return false, false
	}
	base, err := ipv4Key(m.cfg.LANBase)
	if err != nil {
		return false, false
	}
	mask := binary.NativeEndian.Uint32(m.cfg.LANMask)
	return (src & mask) == (base & mask), (dst & mask) == (base & mask)
}

func ipv4Key(ip net.IP) (uint32, error) {
	ip4 := ip.To4()
	if ip4 == nil {
		return 0, fmt.Errorf("not an IPv4 address: %v", ip)
	}
	return binary.NativeEndian.Uint32(ip4), nil
}

func keyIPv4(k uint32) string {
	var b [4]byte
	binary.NativeEndian.PutUint32(b[:], k)
	return net.IP(b[:]).String()
}

func (m *Manager) writeConfigMap() error {
	host, _ := ipv4Key(m.cfg.HostIP)
	base := uint32(0)
	if m.cfg.LANBase != nil {
		base, _ = ipv4Key(m.cfg.LANBase)
	}
	mask := uint32(0)
	if len(m.cfg.LANMask) == 4 {
		mask = binary.NativeEndian.Uint32(m.cfg.LANMask)
	}
	values := map[uint32]uint32{
		0: host,
		1: base,
		2: mask,
		3: uint32(m.cfg.HTTPPort),
	}
	for k, v := range values {
		if err := m.objs.ConfigMap.Update(k, v, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("config_map[%d]: %w", k, err)
		}
	}
	return nil
}

var defaultDoHIPv4s = []string{
	"1.1.1.1", "1.0.0.1",
	"8.8.8.8", "8.8.4.4",
	"9.9.9.9", "149.112.112.112",
	"94.140.14.14", "94.140.15.15",
	"208.67.222.222", "208.67.220.220",
	"76.76.2.0", "76.76.10.0",
	"185.228.168.9", "185.228.169.9",
	"45.90.28.0", "45.90.30.0",
}

func (m *Manager) writeDoHMap() error {
	if m.objs == nil || m.objs.DohIpMap == nil {
		return nil
	}
	val := uint8(1)
	for _, s := range defaultDoHIPv4s {
		ip := net.ParseIP(s)
		if ip == nil {
			continue
		}
		k, err := ipv4Key(ip)
		if err != nil {
			continue
		}
		if err := m.objs.DohIpMap.Update(k, val, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("doh_ip_map[%s]: %w", s, err)
		}
	}
	return nil
}

// Mode reports the active datapath backend.
func (m *Manager) Mode() string { return "ebpf" }

// KernelStats reads aggregated per-CPU counters from stats_map.
func (m *Manager) KernelStats() map[string]uint64 {
	out := map[string]uint64{}
	if m.objs == nil || m.objs.StatsMap == nil {
		return out
	}
	names := []string{
		"packets_total", "bytes_total", "dropped_quarantine",
		"dropped_wan", "lateral_events", "ext_dns_events", "ringbuf_drops",
	}
	for i, name := range names {
		var perCPU []uint64
		if err := m.objs.StatsMap.Lookup(uint32(i), &perCPU); err == nil {
			var sum uint64
			for _, v := range perCPU {
				sum += v
			}
			out[name] = sum
		}
	}
	return out
}

// SetPolicy writes (or clears, when flags == 0) the policy for an IPv4 address.
func (m *Manager) SetPolicy(ip string, flags uint32) error {
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.To4() == nil {
		return fmt.Errorf("invalid IPv4 address %q", ip)
	}
	key, _ := ipv4Key(parsed)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || !m.attached {
		return errors.New("ebpf datapath is not attached")
	}
	var err error
	if flags == 0 {
		err = m.objs.PolicyMap.Delete(key)
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			err = nil
		}
	} else {
		err = m.objs.PolicyMap.Update(key, firewallDevicePolicy{Flags: flags}, ebpf.UpdateAny)
	}
	if err != nil {
		m.lastErr = err
	}
	return err
}

// DeletePolicy removes a device's policy entry.
func (m *Manager) DeletePolicy(ip string) error { return m.SetPolicy(ip, 0) }

// DrainTraffic returns positive counter deltas since the previous call and
// deletes idle flow keys older than 120 seconds from the kernel map. The
// previous snapshot is kept in userspace so a 5-second tick never loses bytes.
func (m *Manager) DrainTraffic(now time.Time) ([]FlowDelta, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || !m.attached {
		return nil, errors.New("ebpf datapath is not attached")
	}
	if now.IsZero() {
		now = time.Now()
	}
	type entry struct {
		k firewallFlowKey
		v firewallFlowStats
	}
	var entries []entry
	iter := m.objs.TrafficMap.Iterate()
	var k firewallFlowKey
	var v firewallFlowStats
	for iter.Next(&k, &v) {
		entries = append(entries, entry{k: k, v: v})
	}
	if err := iter.Err(); err != nil {
		m.lastErr = err
		return nil, fmt.Errorf("iterate traffic_map: %w", err)
	}
	next := make(map[firewallFlowKey]firewallFlowStats, len(entries))
	out := make([]FlowDelta, 0, len(entries))
	staleAfter := uint64(120 * time.Second)
	nowNs := uint64(now.UnixNano())
	var stale []firewallFlowKey
	for _, e := range entries {
		cur := e.v
		next[e.k] = cur
		var dPackets, dBytes uint64
		if prev, ok := m.prev[e.k]; ok && cur.Packets >= prev.Packets && cur.Bytes >= prev.Bytes {
			dPackets = cur.Packets - prev.Packets
			dBytes = cur.Bytes - prev.Bytes
		} else {
			// New key (or the LRU evicted and recreated it): treat current as delta.
			dPackets, dBytes = cur.Packets, cur.Bytes
		}
		if cur.LastSeenNs > 0 && nowNs > cur.LastSeenNs && nowNs-cur.LastSeenNs > staleAfter {
			stale = append(stale, e.k)
		}
		if dPackets == 0 && dBytes == 0 {
			continue
		}
		src := keyIPv4(e.k.SrcIp)
		dst := keyIPv4(e.k.DstIp)
		srcLocal, dstLocal := m.localEndpoints(e.k.SrcIp, e.k.DstIp)
		devDir := e.k.Dir // 0 = device receives, 1 = device sends
		deviceIP, remoteIP := src, dst
		if srcLocal {
			devDir = 1
		} else if dstLocal {
			devDir = 0
			deviceIP, remoteIP = dst, src
		} else if e.k.Dir == 0 {
			// Fallback when no LAN subnet is known: ingress belongs to dst.
			devDir = 0
			deviceIP, remoteIP = dst, src
		}
		fd := FlowDelta{
			SrcIP: src, DstIP: dst, DstPort: e.k.DstPort, Proto: ProtoName(e.k.Proto),
			Dir: devDir, Bytes: int64(dBytes), Packets: int64(dPackets),
			LastSeen: time.Unix(0, int64(cur.LastSeenNs)),
			DeviceIP: deviceIP, RemoteIP: remoteIP,
		}
		out = append(out, fd)
	}
	m.prev = next
	for _, key := range stale {
		if err := m.objs.TrafficMap.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			m.lastErr = err
		}
	}
	return out, nil
}

func (m *Manager) readEvents() {
	defer m.wg.Done()
	defer close(m.events)
	for {
		record, err := m.reader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || errors.Is(err, os.ErrClosed) {
				return
			}
			select {
			case <-m.stop:
				return
			default:
			}
			m.mu.Lock()
			m.lastErr = err
			m.mu.Unlock()
			// Transient read errors (for example EINTR) retry; persistent
			// closure is handled by Close closing the reader.
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			if strings.Contains(strings.ToLower(err.Error()), "closed") {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		// struct ring_event: ts_ns(8), src_ip(4), dst_ip(4), dst_port(2),
		// proto(1), event_type(1), plus 4 bytes of trailing alignment padding.
		if len(record.RawSample) < 20 {
			continue
		}
		raw := record.RawSample
		ev := Event{
			TS:      time.Unix(0, int64(binary.NativeEndian.Uint64(raw[0:8]))),
			SrcIP:   keyIPv4(binary.NativeEndian.Uint32(raw[8:12])),
			DstIP:   keyIPv4(binary.NativeEndian.Uint32(raw[12:16])),
			DstPort: binary.NativeEndian.Uint16(raw[16:18]),
			Proto:   raw[18],
			Type:    EventType(raw[19]),
		}
		ev.DeviceIP = ev.SrcIP
		select {
		case m.events <- ev:
		case <-m.stop:
			return
		default:
			// Never let a burst of kernel events block teardown or traffic
			// flushing; the channel is intentionally lossy under flood.
		}
	}
}

// Events returns the read-only event stream.
func (m *Manager) Events() <-chan Event { return m.events }

// Attached reports whether both TC classifiers are currently installed.
func (m *Manager) Attached() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.attached && !m.closed
}

// Enabled implements Datapath.
func (m *Manager) Enabled() bool { return m.Attached() }

// LastError returns the most recent datapath error.
func (m *Manager) LastError() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastErr
}

// Close detaches both TC filters, stops the ring-buffer reader, and closes all
// BPF FDs. It is idempotent and safe to call after partial construction.
func (m *Manager) Close() error {
	if m == nil {
		return nil
	}
	m.closeOnce.Do(func() {
		close(m.stop)
		m.mu.Lock()
		m.closed = true
		m.mu.Unlock()

		// Closing the ring reader unblocks readEvents so we can detach safely.
		if m.reader != nil {
			_ = m.reader.Close()
		}
		m.wg.Wait()

		var firstErr error
		if m.cfg.Interface != "" {
			if link, err := netlink.LinkByName(m.cfg.Interface); err == nil {
				for _, x := range []struct {
					parent uint32
					name   string
				}{
					{netlink.HANDLE_MIN_INGRESS, IngressFilterName},
					{netlink.HANDLE_MIN_EGRESS, EgressFilterName},
				} {
					if err := deleteNamedFilter(link, x.parent, x.name); err != nil && firstErr == nil {
						firstErr = err
					}
				}
			} else if !errors.Is(err, unix.ENODEV) {
				firstErr = err
			}
		}
		if m.objs != nil {
			if err := m.objs.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		m.mu.Lock()
		m.attached = false
		if firstErr != nil {
			m.lastErr = firstErr
		}
		m.mu.Unlock()
	})
	return nil
}
