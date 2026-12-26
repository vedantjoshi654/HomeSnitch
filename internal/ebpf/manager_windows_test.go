//go:build windows

package ebpf

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
	"unsafe"

	"github.com/homesnitch/homesnitch/internal/model"
)

func TestWindowsWFPStructABI(t *testing.T) {
	// Verify Windows x64 ABI struct sizes match fwpmtypes.h / fwpmu.h.
	if unsafe.Sizeof(fwpmSession0{}) != 72 {
		t.Fatalf("fwpmSession0 size = %d, want 72", unsafe.Sizeof(fwpmSession0{}))
	}
	if unsafe.Sizeof(fwpmSublayer0{}) != 72 {
		t.Fatalf("fwpmSublayer0 size = %d, want 72", unsafe.Sizeof(fwpmSublayer0{}))
	}
	if unsafe.Sizeof(fwpV4AddrAndMask{}) != 8 {
		t.Fatalf("fwpV4AddrAndMask size = %d, want 8", unsafe.Sizeof(fwpV4AddrAndMask{}))
	}
	if unsafe.Sizeof(fwpmAction0{}) != 20 {
		t.Fatalf("fwpmAction0 size = %d, want 20", unsafe.Sizeof(fwpmAction0{}))
	}
}

func TestWindowsPacketAccountingAndEvents(t *testing.T) {
	m := &Manager{
		cfg: configForTest(),
		events:     make(chan Event, 16),
		stop:       make(chan struct{}),
		policies:   map[string]uint32{"192.168.1.50": model.FlagLogLateral | model.FlagExtDNS},
		flows:      map[flowKeyWin]*flowValWin{},
		prev:       map[flowKeyWin]flowValWin{},
		attached:   true,
		hostIPu32:  binary.BigEndian.Uint32(net.IPv4(192, 168, 1, 2).To4()),
		lanBaseu32: binary.BigEndian.Uint32(net.IPv4(192, 168, 1, 0).To4()),
		lanMasku32: 0xFFFFFF00,
		npcap:      1, // simulate Npcap flow map mode for DrainTraffic unit test
	}
	now := time.Now()
	// 1. Outbound HTTPS packet to DoH resolver 1.1.1.1:443 -> triggers EventExternalDNS + FlowDelta.
	m.recordPacket(synPacket("192.168.1.50", "1.1.1.1", 51234, 443), now)
	// 2. Lateral TCP SYN probe from .50 to .99:22 -> triggers EventLateralProbe.
	m.recordPacket(synPacket("192.168.1.50", "192.168.1.99", 51235, 22), now)

	deltas, err := m.DrainTraffic(now.Add(time.Second))
	if err != nil {
		t.Fatalf("DrainTraffic: %v", err)
	}
	if len(deltas) != 2 {
		t.Fatalf("deltas = %d, want 2: %+v", len(deltas), deltas)
	}
	var gotDoH, gotLat bool
	for i := 0; i < 2; i++ {
		select {
		case ev := <-m.Events():
			if ev.Type == EventExternalDNS && ev.DstIP == "1.1.1.1" && ev.DstPort == 443 {
				gotDoH = true
			}
			if ev.Type == EventLateralProbe && ev.DstIP == "192.168.1.99" && ev.DstPort == 22 {
				gotLat = true
			}
		case <-time.After(time.Second):
			t.Fatal("missing expected security event")
		}
	}
	if !gotDoH || !gotLat {
		t.Fatalf("events: doh=%v lat=%v", gotDoH, gotLat)
	}
	// Verify native Windows socket table reader runs cleanly without panic.
	_ = readActiveTCPRows()
}

func TestWindowsManagerOpenCloseLifecycle(t *testing.T) {
	m, err := NewManager(Config{
		Interface:     "Loopback Pseudo-Interface 1",
		HostIP:        net.IPv4(127, 0, 0, 1),
		LANBase:       net.IPv4(127, 0, 0, 0),
		LANMask:       net.CIDRMask(8, 32),
		FlushInterval: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if !m.Attached() || m.Mode() == "" {
		t.Fatalf("attached=%v mode=%q", m.Attached(), m.Mode())
	}
	if err := m.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if m.Attached() {
		t.Fatal("still attached after Close")
	}
}

func configForTest() Config {
	return Config{
		Interface:     "Loopback",
		HostIP:        net.IPv4(192, 168, 1, 2),
		LANBase:       net.IPv4(192, 168, 1, 0),
		LANMask:       net.CIDRMask(24, 32),
		FlushInterval: 5 * time.Second,
	}
}

func synPacket(src, dst string, sport, dport uint16) []byte {
	buf := make([]byte, 54)
	binary.BigEndian.PutUint16(buf[12:14], 0x0800)
	buf[14] = 0x45
	binary.BigEndian.PutUint16(buf[16:18], 40)
	buf[23] = 6 // TCP
	copy(buf[26:30], net.ParseIP(src).To4())
	copy(buf[30:34], net.ParseIP(dst).To4())
	binary.BigEndian.PutUint16(buf[34:36], sport)
	binary.BigEndian.PutUint16(buf[36:38], dport)
	buf[47] = 0x02 // SYN only
	return buf
}
