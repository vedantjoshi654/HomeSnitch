package ebpf

import (
	"net"
	"time"
)

// Filter identifiers. They are deterministic so orphan cleanup can find and
// delete stale filters after an unclean shutdown.
const (
	IngressFilterName = "homesnitch_ingress"
	EgressFilterName  = "homesnitch_egress"
	FilterPriority    = 42
)

// Config parameterizes the kernel datapath.
type Config struct {
	Interface     string
	HostIP        net.IP
	LANBase       net.IP
	LANMask       net.IPMask
	HTTPPort      uint16
	FlushInterval time.Duration
}

// EventType matches the EVT_* constants in bpf/headers/common.h.
type EventType uint8

const (
	EventLateralProbe EventType = 1
	EventExternalDNS  EventType = 2
	EventBlockedWAN   EventType = 3
)

// Event is a decoded ring-buffer security event.
type Event struct {
	TS       time.Time `json:"ts"`
	SrcIP    string    `json:"src_ip"`
	DstIP    string    `json:"dst_ip"`
	DstPort  uint16    `json:"dst_port"`
	Proto    uint8     `json:"proto"`
	Type     EventType `json:"event_type"`
	DeviceIP string    `json:"device_ip"` // egress source or ingress destination
}

// ProtoName converts an IP protocol number to the label stored in SQLite.
func ProtoName(proto uint8) string {
	switch proto {
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	case 1:
		return "ICMP"
	default:
		return "OTHER"
	}
}

// FlowDelta is the positive change in one kernel flow counter since the last
// drain. Dir is 0 for ingress and 1 for egress.
type FlowDelta struct {
	SrcIP    string
	DstIP    string
	DstPort  uint16
	Proto    string
	Dir      uint8
	Bytes    int64
	Packets  int64
	DeviceIP string // egress: src; ingress: dst
	RemoteIP string // egress: dst; ingress: src
	LastSeen time.Time
}

// PolicySyncer is the narrow interface used by the API and policy engine so
// non-Linux builds and tests can run without a kernel datapath.
type PolicySyncer interface {
	SetPolicy(ip string, flags uint32) error
	DeletePolicy(ip string) error
	Attached() bool
	Enabled() bool
	LastError() error
}

// Datapath is the full runtime surface consumed by the daemon.
type Datapath interface {
	PolicySyncer
	DrainTraffic(now time.Time) ([]FlowDelta, error)
	Events() <-chan Event
	Close() error
}

// NoopDatapath is a safe PolicySyncer for tests and non-Linux hosts.
type NoopDatapath struct {
	Policies   map[string]uint32
	Err        error
	IsAttached bool
}

// NewNoopDatapath returns an in-memory policy sink.
func NewNoopDatapath() *NoopDatapath {
	return &NoopDatapath{Policies: map[string]uint32{}}
}

func (n *NoopDatapath) SetPolicy(ip string, flags uint32) error {
	if n.Err != nil {
		return n.Err
	}
	if n.Policies == nil {
		n.Policies = map[string]uint32{}
	}
	n.Policies[ip] = flags
	return nil
}

func (n *NoopDatapath) DeletePolicy(ip string) error {
	if n.Err != nil {
		return n.Err
	}
	delete(n.Policies, ip)
	return nil
}

func (n *NoopDatapath) DrainTraffic(time.Time) ([]FlowDelta, error) { return nil, nil }
func (n *NoopDatapath) Events() <-chan Event                        { return make(chan Event) }
func (n *NoopDatapath) Close() error                                { return nil }
func (n *NoopDatapath) Attached() bool                              { return n.IsAttached }
func (n *NoopDatapath) Enabled() bool                               { return n.IsAttached }
func (n *NoopDatapath) LastError() error                            { return n.Err }
