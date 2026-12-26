// Package intercept implements opt-in selective ARP redirection for locked
// ISP routers where router DHCP DNS cannot be customized.
//
// Strict safety guarantees:
//  1. Completely disabled unless globally opted in (--enable-arp-intercept) AND
//     enabled per device (arp_intercept = 1, Class C only).
//  2. Refuses to start unless OS IPv4 forwarding is enabled.
//  3. Sends rate-limited unicast ARP replies (every 2 seconds) only to opted-in
//     targets.
//  4. Immediately transmits 5 corrective ARP restoration packets to both target
//     and gateway whenever a device is removed or the controller stops.
package intercept

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/homesnitch/homesnitch/internal/model"
)

const (
	// RestoreBurstCount is the guaranteed corrective ARP packet count on stop.
	RestoreBurstCount = 5
	// RelayInterval is the rate-limit period between unicast ARP refreshes.
	RelayInterval = 2 * time.Second
)

var (
	ErrDisabled          = errors.New("ARP interception is disabled globally (--enable-arp-intercept required)")
	ErrIPForwardDisabled = errors.New("IP forwarding is disabled on this host; refusing ARP interception to avoid breaking LAN internet")
	ErrGatewayUnknown    = errors.New("cannot determine gateway IP/MAC for ARP interception")
)

// Target represents an opted-in Class C device to redirect.
type Target struct {
	DeviceID string
	IP       net.IP
	MAC      net.HardwareAddr
}

// Sender abstracts raw L2 Ethernet frame transmission (AF_PACKET on Linux,
// Npcap on Windows, or mock recorder in unit tests).
type Sender interface {
	SendFrame(frame []byte) error
	Close() error
}

// Config configures the ARP interception controller.
type Config struct {
	Enabled        bool
	Interface      string
	HostIP         net.IP
	HostMAC        net.HardwareAddr
	GatewayIP      net.IP
	GatewayMAC     net.HardwareAddr
	Logger         func(format string, args ...any)
	CheckIPForward func() (bool, error)
	OpenSender     func(iface string) (Sender, error)
	Interval       time.Duration
}

// Controller manages selective unicast ARP redirection with guaranteed teardown.
type Controller struct {
	cfg    Config
	sender Sender

	mu      sync.Mutex
	active  map[string]Target
	running bool
	closed  bool
	lastErr error

	stopCh   chan struct{}
	wg       sync.WaitGroup
	stopOnce sync.Once
}

// NewController constructs an ARP controller. It does NOT send packets until
// SyncTargets is given at least one opted-in target and pre-flight checks pass.
func NewController(cfg Config) *Controller {
	if cfg.Logger == nil {
		cfg.Logger = func(string, ...any) {}
	}
	if cfg.CheckIPForward == nil {
		cfg.CheckIPForward = ipForwardEnabled
	}
	if cfg.OpenSender == nil {
		cfg.OpenSender = openRawSender
	}
	if cfg.Interval <= 0 {
		cfg.Interval = RelayInterval
	}
	return &Controller{
		cfg:    cfg,
		active: map[string]Target{},
		stopCh: make(chan struct{}),
	}
}

// ActiveCount reports how many devices are currently under ARP redirection.
func (c *Controller) ActiveCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.active)
}

// LastError returns the most recent refusal or transport error.
func (c *Controller) LastError() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastErr
}

// SyncDevices filters devices to eligible opted-in targets (Class C +
// arp_intercept=true + valid IP/MAC), starts/updates redirection when needed,
// and immediately transmits 5 corrective restore packets for any removed target.
func (c *Controller) SyncDevices(ctx context.Context, devices []model.Device) error {
	if !c.cfg.Enabled {
		c.clearAll()
		return nil
	}
	desired := map[string]Target{}
	for _, d := range devices {
		if !d.ARPIntercept || d.PolicyClass != model.ClassC {
			continue
		}
		ip := net.ParseIP(d.CurrentIP).To4()
		mac, err := net.ParseMAC(d.PrimaryMAC)
		if ip == nil || err != nil || len(mac) != 6 {
			continue
		}
		if c.cfg.GatewayIP != nil && ip.Equal(c.cfg.GatewayIP) {
			continue
		}
		if c.cfg.HostIP != nil && ip.Equal(c.cfg.HostIP) {
			continue
		}
		desired[d.ID] = Target{DeviceID: d.ID, IP: ip, MAC: mac}
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	if len(desired) == 0 {
		c.mu.Unlock()
		c.clearAll()
		return nil
	}
	// Pre-flight check: verify IP forwarding is turned on before ever sending
	// a redirecting ARP packet.
	ok, err := c.cfg.CheckIPForward()
	if err != nil || !ok {
		if err == nil {
			err = ErrIPForwardDisabled
		}
		c.lastErr = err
		c.mu.Unlock()
		c.clearAll()
		return err
	}
	if err := c.ensureReadyLocked(); err != nil {
		c.lastErr = err
		c.mu.Unlock()
		return err
	}

	// Restore any targets that were toggled off or downgraded from Class C.
	var removed []Target
	for id, old := range c.active {
		if _, still := desired[id]; !still {
			removed = append(removed, old)
			delete(c.active, id)
		}
	}
	for id, t := range desired {
		c.active[id] = t
	}
	c.lastErr = nil
	if !c.running {
		c.running = true
		c.stopCh = make(chan struct{})
		c.wg.Add(1)
		go c.loop(ctx, c.stopCh)
	}
	sender := c.sender
	c.mu.Unlock()

	for _, t := range removed {
		c.restoreTarget(sender, t)
	}
	return nil
}

func (c *Controller) ensureReadyLocked() error {
	if len(c.cfg.HostMAC) != 6 || c.cfg.HostIP == nil || c.cfg.HostIP.To4() == nil {
		if err := populateHostInfo(&c.cfg); err != nil {
			return err
		}
	}
	if len(c.cfg.GatewayMAC) != 6 || c.cfg.GatewayIP == nil || c.cfg.GatewayIP.To4() == nil {
		if err := populateGatewayInfo(&c.cfg); err != nil {
			return fmt.Errorf("%w: %v", ErrGatewayUnknown, err)
		}
	}
	if c.sender == nil {
		s, err := c.cfg.OpenSender(c.cfg.Interface)
		if err != nil {
			return err
		}
		c.sender = s
	}
	return nil
}

func (c *Controller) loop(ctx context.Context, stopCh chan struct{}) {
	defer c.wg.Done()
	c.tick()
	ticker := time.NewTicker(c.cfg.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-stopCh:
			return
		case <-ticker.C:
			c.tick()
		}
	}
}

func (c *Controller) tick() {
	c.mu.Lock()
	if c.closed || c.sender == nil || len(c.active) == 0 {
		c.mu.Unlock()
		return
	}
	targets := make([]Target, 0, len(c.active))
	for _, t := range c.active {
		targets = append(targets, t)
	}
	sender := c.sender
	hostMAC := c.cfg.HostMAC
	gwIP := c.cfg.GatewayIP
	gwMAC := c.cfg.GatewayMAC
	c.mu.Unlock()

	for _, t := range targets {
		// Tell target that gateway IP is at our HostMAC.
		f1 := BuildARPReply(hostMAC, gwIP, t.MAC, t.IP)
		// Tell gateway that target IP is at our HostMAC.
		f2 := BuildARPReply(hostMAC, t.IP, gwMAC, gwIP)
		if err := sender.SendFrame(f1); err != nil {
			c.cfg.Logger("arp intercept: send to %s: %v", t.IP, err)
		}
		if err := sender.SendFrame(f2); err != nil {
			c.cfg.Logger("arp intercept: send to gateway for %s: %v", t.IP, err)
		}
	}
}

func (c *Controller) restoreTarget(sender Sender, t Target) {
	if sender == nil || len(c.cfg.GatewayMAC) != 6 || c.cfg.GatewayIP == nil {
		return
	}
	toTarget := BuildARPReply(c.cfg.GatewayMAC, c.cfg.GatewayIP, t.MAC, t.IP)
	toGateway := BuildARPReply(t.MAC, t.IP, c.cfg.GatewayMAC, c.cfg.GatewayIP)
	for i := 0; i < RestoreBurstCount; i++ {
		_ = sender.SendFrame(toTarget)
		_ = sender.SendFrame(toGateway)
	}
}

func (c *Controller) clearAll() {
	c.mu.Lock()
	if !c.running && len(c.active) == 0 {
		c.mu.Unlock()
		return
	}
	targets := make([]Target, 0, len(c.active))
	for id, t := range c.active {
		targets = append(targets, t)
		delete(c.active, id)
	}
	stopCh := c.stopCh
	wasRunning := c.running
	c.running = false
	sender := c.sender
	c.sender = nil
	c.mu.Unlock()

	if wasRunning && stopCh != nil {
		close(stopCh)
		c.wg.Wait()
	}
	for _, t := range targets {
		c.restoreTarget(sender, t)
	}
	if sender != nil {
		_ = sender.Close()
	}
}

// Close restores ARP tables for all active targets with 5 corrective ARP
// packets each and closes the raw socket. Safe to call multiple times.
func (c *Controller) Close() error {
	if c == nil {
		return nil
	}
	c.stopOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()
		c.clearAll()
	})
	return nil
}

// BuildARPReply builds a valid 42-byte Ethernet + ARP reply frame (opcode 2).
func BuildARPReply(srcMAC net.HardwareAddr, srcIP net.IP, dstMAC net.HardwareAddr, dstIP net.IP) []byte {
	frame := make([]byte, 42)
	copy(frame[0:6], dstMAC)
	copy(frame[6:12], srcMAC)
	binary.BigEndian.PutUint16(frame[12:14], 0x0806) // ARP

	arp := frame[14:]
	binary.BigEndian.PutUint16(arp[0:2], 1)      // Ethernet
	binary.BigEndian.PutUint16(arp[2:4], 0x0800) // IPv4
	arp[4] = 6                                   // HW len
	arp[5] = 4                                   // Proto len
	binary.BigEndian.PutUint16(arp[6:8], 2)      // Opcode: Reply
	copy(arp[8:14], srcMAC)
	copy(arp[14:18], srcIP.To4())
	copy(arp[18:24], dstMAC)
	copy(arp[24:28], dstIP.To4())
	return frame
}
