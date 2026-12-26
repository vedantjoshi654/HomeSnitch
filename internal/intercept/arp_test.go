package intercept

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/homesnitch/homesnitch/internal/model"
)

type mockSender struct {
	mu     sync.Mutex
	frames [][]byte
	closed bool
}

func (m *mockSender) SendFrame(frame []byte) error {
	cp := append([]byte(nil), frame...)
	m.mu.Lock()
	m.frames = append(m.frames, cp)
	m.mu.Unlock()
	return nil
}

func (m *mockSender) Close() error {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	return nil
}

func (m *mockSender) snapshot() [][]byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([][]byte, len(m.frames))
	copy(out, m.frames)
	return out
}

func TestARPPreFlightAnd5PacketRestore(t *testing.T) {
	hostMAC := net.HardwareAddr{0xaa, 0x00, 0x00, 0x00, 0x00, 0x01}
	gwMAC := net.HardwareAddr{0xbb, 0x00, 0x00, 0x00, 0x00, 0x02}
	devMAC := net.HardwareAddr{0xcc, 0x00, 0x00, 0x00, 0x00, 0x03}
	hostIP := net.IPv4(192, 168, 1, 2)
	gwIP := net.IPv4(192, 168, 1, 1)
	devIP := "192.168.1.55"

	cam := model.Device{
		ID:           "cam-1",
		PrimaryMAC:   devMAC.String(),
		CurrentIP:    devIP,
		PolicyClass:  model.ClassC,
		ARPIntercept: true,
	}
	phone := model.Device{
		ID:           "phone-1",
		PrimaryMAC:   "dd:00:00:00:00:04",
		CurrentIP:    "192.168.1.60",
		PolicyClass:  model.ClassA,
		ARPIntercept: true, // non-Class C must never be intercepted
	}

	// 1. Disabled globally -> no-op, zero frames sent.
	sender := &mockSender{}
	cDisabled := NewController(Config{
		Enabled:        false,
		HostIP:         hostIP,
		HostMAC:        hostMAC,
		GatewayIP:      gwIP,
		GatewayMAC:     gwMAC,
		CheckIPForward: func() (bool, error) { return true, nil },
		OpenSender:     func(string) (Sender, error) { return sender, nil },
	})
	if err := cDisabled.SyncDevices(context.Background(), []model.Device{cam, phone}); err != nil {
		t.Fatalf("disabled sync: %v", err)
	}
	if len(sender.snapshot()) != 0 || cDisabled.ActiveCount() != 0 {
		t.Fatalf("disabled controller sent frames or activated targets")
	}

	// 2. IP forwarding off -> refuses to activate.
	cNoFwd := NewController(Config{
		Enabled:        true,
		HostIP:         hostIP,
		HostMAC:        hostMAC,
		GatewayIP:      gwIP,
		GatewayMAC:     gwMAC,
		CheckIPForward: func() (bool, error) { return false, nil },
		OpenSender:     func(string) (Sender, error) { return sender, nil },
	})
	err := cNoFwd.SyncDevices(context.Background(), []model.Device{cam})
	if !errors.Is(err, ErrIPForwardDisabled) {
		t.Fatalf("expected ErrIPForwardDisabled, got %v", err)
	}
	if len(sender.snapshot()) != 0 || cNoFwd.ActiveCount() != 0 {
		t.Fatal("activated despite ip_forward=0")
	}

	// 3. Enabled + ip_forward=1 -> redirects ONLY Class C opted-in target and
	// sends 5 corrective restore packets to BOTH target and gateway on Close().
	sender = &mockSender{}
	c := NewController(Config{
		Enabled:        true,
		Interface:      "eth0",
		HostIP:         hostIP,
		HostMAC:        hostMAC,
		GatewayIP:      gwIP,
		GatewayMAC:     gwMAC,
		Interval:       40 * time.Millisecond,
		CheckIPForward: func() (bool, error) { return true, nil },
		OpenSender:     func(string) (Sender, error) { return sender, nil },
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := c.SyncDevices(ctx, []model.Device{cam, phone}); err != nil {
		t.Fatalf("SyncDevices: %v", err)
	}
	if c.ActiveCount() != 1 {
		t.Fatalf("ActiveCount = %d, want 1 (Class C only)", c.ActiveCount())
	}
	time.Sleep(70 * time.Millisecond)
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !sender.closed {
		t.Fatal("sender not closed on Close()")
	}

	frames := sender.snapshot()
	var restoreToCam, restoreToGW int
	for _, f := range frames {
		if len(f) != 42 || binary.BigEndian.Uint16(f[12:14]) != 0x0806 {
			t.Fatalf("invalid ARP frame length/type: %d", len(f))
		}
		dstMAC := net.HardwareAddr(f[0:6]).String()
		srcMAC := net.HardwareAddr(f[6:12]).String()
		senderIP := net.IP(f[28:32]).String()
		// Corrective packet to cam: dst=devMAC, senderMAC=gwMAC, senderIP=gwIP
		if dstMAC == devMAC.String() && srcMAC == gwMAC.String() && senderIP == gwIP.String() {
			restoreToCam++
		}
		// Corrective packet to gateway: dst=gwMAC, senderMAC=devMAC, senderIP=devIP
		if dstMAC == gwMAC.String() && srcMAC == devMAC.String() && senderIP == devIP {
			restoreToGW++
		}
	}
	if restoreToCam != RestoreBurstCount || restoreToGW != RestoreBurstCount {
		t.Fatalf("restore packets: toCam=%d toGW=%d, want %d/%d (total frames=%d)",
			restoreToCam, restoreToGW, RestoreBurstCount, RestoreBurstCount, len(frames))
	}
}
