//go:build windows

package discovery

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"sync"
	"time"
	"unsafe"

	mdns "github.com/miekg/dns"
	"golang.org/x/sys/windows"
)

var (
	modWinIPHlp      = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIpNetTbl  = modWinIPHlp.NewProc("GetIpNetTable")
	procSendARP      = modWinIPHlp.NewProc("SendARP")
)

type mibIPNetRow struct {
	Index       uint32
	PhysAddrLen uint32
	PhysAddr    [8]byte
	Addr        uint32
	Type        uint32
}

// Sniffer discovers LAN devices on Windows using Npcap raw L2 capture (when
// available) combined with native Windows ARP cache polling, gentle SendARP
// subnet sweeps, and mDNS/SSDP multicast listening. Zero CGO required.
type Sniffer struct {
	Iface     string
	Processor *Processor
	Logf      func(format string, args ...any)

	mu      sync.Mutex
	ipToMAC map[string]string
	npcap   *NpcapHandle
}

// NewSniffer wires a Windows discovery engine to a persistence handler.
func NewSniffer(iface string, handler Handler, logf func(string, ...any)) *Sniffer {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &Sniffer{
		Iface:     iface,
		Processor: NewProcessor(handler),
		Logf:      logf,
		ipToMAC:   map[string]string{},
	}
}

// Run captures and discovers LAN hosts until ctx is cancelled.
func (s *Sniffer) Run(ctx context.Context) error {
	if s.Iface == "loopback" {
		return ErrCaptureUnsupported
	}
	ifi, err := net.InterfaceByName(s.Iface)
	if err != nil {
		return err
	}
	ifIndex := uint32(ifi.Index)
	s.recordLocalHost(ctx)

	var wg sync.WaitGroup
	// Try Npcap raw L2 capture first for full ARP/DHCP/mDNS/SSDP visibility.
	if h, err := OpenNpcapByIface(s.Iface, 250); err == nil {
		s.mu.Lock()
		s.npcap = h
		s.mu.Unlock()
		s.Logf("discovery: Npcap passive L2 capture active on %s", s.Iface)
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer h.Close()
			buf := make([]byte, 65536)
			for ctx.Err() == nil {
				frame, ok, rerr := h.NextPacket(buf)
				if rerr != nil {
					if ctx.Err() == nil && !errors.Is(rerr, net.ErrClosed) {
						s.Logf("discovery: npcap read: %v", rerr)
					}
					return
				}
				if !ok || !FrameLooksInteresting(frame) {
					continue
				}
				if obsList, perr := s.Processor.ProcessFrame(ctx, frame, time.Now()); perr == nil {
					for _, o := range obsList {
						if o.IP != "" && o.MAC != "" {
							s.rememberIPMAC(o.IP, o.MAC)
						}
					}
				}
			}
		}()
	} else {
		s.Logf("discovery: Npcap capture unavailable (%v); using Windows ARP + mDNS/SSDP discovery", err)
	}

	// Native Windows ARP table poller + periodic subnet SendARP sweep.
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.pollARPTable(ctx, ifIndex)
		go s.sweepSubnetARP(ctx)
		arpTick := time.NewTicker(5 * time.Second)
		sweepTick := time.NewTicker(3 * time.Minute)
		defer arpTick.Stop()
		defer sweepTick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-arpTick.C:
				s.pollARPTable(ctx, ifIndex)
			case <-sweepTick.C:
				s.sweepSubnetARP(ctx)
			}
		}
	}()

	// Native multicast listeners (mDNS 224.0.0.251:5353 + SSDP 239.255.255.250:1900).
	wg.Add(2)
	go func() {
		defer wg.Done()
		s.listenMDNS(ctx)
	}()
	go func() {
		defer wg.Done()
		s.listenSSDP(ctx)
	}()

	<-ctx.Done()
	s.Cleanup()
	wg.Wait()
	return nil
}

// Cleanup closes any active Npcap handle.
func (s *Sniffer) Cleanup() {
	s.mu.Lock()
	h := s.npcap
	s.npcap = nil
	s.mu.Unlock()
	if h != nil {
		_ = h.Close()
	}
}

func (s *Sniffer) rememberIPMAC(ip, mac string) {
	if ip == "" || mac == "" {
		return
	}
	s.mu.Lock()
	s.ipToMAC[ip] = NormalizeMAC(mac)
	s.mu.Unlock()
}

func (s *Sniffer) lookupMAC(ip string) string {
	s.mu.Lock()
	mac := s.ipToMAC[ip]
	s.mu.Unlock()
	if mac != "" {
		return mac
	}
	if resolved := sendARP(ip); resolved != "" {
		s.rememberIPMAC(ip, resolved)
		return resolved
	}
	return ""
}

func (s *Sniffer) recordLocalHost(ctx context.Context) {
	ifi, err := net.InterfaceByName(s.Iface)
	if err != nil {
		return
	}
	mac := NormalizeMAC(ifi.HardwareAddr.String())
	if !IsValidUnicastMAC(mac) {
		return
	}
	var hostIP string
	if addrs, err := ifi.Addrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if ip4 := ipn.IP.To4(); ip4 != nil && !ip4.IsLoopback() && !ip4.IsLinkLocalUnicast() {
					hostIP = ip4.String()
					break
				}
			}
		}
	}
	if hostIP == "" {
		return
	}
	hn, _ := os.Hostname()
	s.rememberIPMAC(hostIP, mac)
	_, _ = s.Processor.ObserveSignals(ctx, []Signal{{
		Kind:            SignalARP,
		MAC:             mac,
		IP:              hostIP,
		Hostname:        sanitizeHostname(hn),
		DHCPVendorClass: "MSFT 5.0",
	}}, time.Now())
}

func (s *Sniffer) pollARPTable(ctx context.Context, ifIndex uint32) {
	var size uint32
	r1, _, _ := procGetIpNetTbl.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if r1 != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) || size < 4 {
		return
	}
	buf := make([]byte, size)
	r1, _, _ = procGetIpNetTbl.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
	if r1 != 0 || len(buf) < 4 {
		return
	}
	count := int(binary.LittleEndian.Uint32(buf[0:4]))
	rowSize := int(unsafe.Sizeof(mibIPNetRow{}))
	if count <= 0 || len(buf) < 4+count*rowSize {
		return
	}
	var sigs []Signal
	for i := 0; i < count; i++ {
		row := (*mibIPNetRow)(unsafe.Pointer(&buf[4+i*rowSize]))
		if ifIndex != 0 && row.Index != ifIndex {
			continue
		}
		// Type 3 = dynamic, Type 4 = static; ignore invalid(2) / other(1)
		if (row.Type != 3 && row.Type != 4) || row.PhysAddrLen != 6 {
			continue
		}
		mac := NormalizeMAC(FormatMAC(row.PhysAddr[:6]))
		if !IsValidUnicastMAC(mac) {
			continue
		}
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], row.Addr)
		ip := ValidIPv4(net.IPv4(b[0], b[1], b[2], b[3]).String())
		if ip == "" {
			continue
		}
		s.rememberIPMAC(ip, mac)
		sigs = append(sigs, Signal{Kind: SignalARP, MAC: mac, IP: ip})
	}
	if len(sigs) > 0 {
		_, _ = s.Processor.ObserveSignals(ctx, sigs, time.Now())
	}
}

func (s *Sniffer) sweepSubnetARP(ctx context.Context) {
	ifi, err := net.InterfaceByName(s.Iface)
	if err != nil {
		return
	}
	var net4 *net.IPNet
	var selfIP net.IP
	if addrs, err := ifi.Addrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if ip4 := ipn.IP.To4(); ip4 != nil && !ip4.IsLoopback() && !ip4.IsLinkLocalUnicast() {
					net4 = &net.IPNet{IP: ip4.Mask(ipn.Mask), Mask: ipn.Mask}
					selfIP = ip4
					break
				}
			}
		}
	}
	if net4 == nil {
		return
	}
	ones, bits := net4.Mask.Size()
	if bits != 32 || ones < 23 {
		// Cap active ARP sweeps to /23 or smaller to stay polite on big networks.
		return
	}
	hostBits := uint32(1) << uint(32-ones)
	if hostBits > 512 {
		hostBits = 512
	}
	base := binary.BigEndian.Uint32(net4.IP.To4())
	jobs := make(chan string, 32)
	var wg sync.WaitGroup
	for w := 0; w < 12; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if ctx.Err() != nil {
					return
				}
				if mac := sendARP(ip); mac != "" {
					s.rememberIPMAC(ip, mac)
					_, _ = s.Processor.ObserveSignals(ctx, []Signal{{Kind: SignalARP, MAC: mac, IP: ip}}, time.Now())
				}
			}
		}()
	}
	for i := uint32(1); i+1 < hostBits; i++ {
		if ctx.Err() != nil {
			break
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], base+i)
		cand := net.IPv4(b[0], b[1], b[2], b[3])
		if cand.Equal(selfIP) {
			continue
		}
		select {
		case jobs <- cand.String():
		case <-ctx.Done():
			break
		}
	}
	close(jobs)
	wg.Wait()
}

func sendARP(ipStr string) string {
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return ""
	}
	dst := binary.LittleEndian.Uint32(ip)
	var macBuf [8]byte
	macLen := uint32(6)
	r1, _, _ := procSendARP.Call(
		uintptr(dst),
		0,
		uintptr(unsafe.Pointer(&macBuf[0])),
		uintptr(unsafe.Pointer(&macLen)),
	)
	if r1 != 0 || macLen != 6 {
		return ""
	}
	mac := NormalizeMAC(FormatMAC(macBuf[:6]))
	if !IsValidUnicastMAC(mac) {
		return ""
	}
	return mac
}

func (s *Sniffer) listenMDNS(ctx context.Context) {
	ifi, _ := net.InterfaceByName(s.Iface)
	addr := &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}
	pc, err := net.ListenMulticastUDP("udp4", ifi, addr)
	if err != nil {
		return
	}
	defer pc.Close()
	go func() {
		<-ctx.Done()
		_ = pc.Close()
	}()
	// Send an initial browse query for common local services.
	s.probeMDNS(pc, addr)

	buf := make([]byte, 8192)
	for ctx.Err() == nil {
		_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, src, rerr := pc.ReadFromUDP(buf)
		if rerr != nil {
			if ctx.Err() != nil || errors.Is(rerr, net.ErrClosed) {
				return
			}
			continue
		}
		if src == nil || src.IP == nil {
			continue
		}
		ip := ValidIPv4(src.IP.String())
		if ip == "" {
			continue
		}
		mac := s.lookupMAC(ip)
		if mac == "" {
			continue
		}
		if sigs := parseMDNS(buf[:n], mac, ip); len(sigs) > 0 {
			_, _ = s.Processor.ObserveSignals(ctx, sigs, time.Now())
		}
	}
}

func (s *Sniffer) probeMDNS(pc *net.UDPConn, dst *net.UDPAddr) {
	m := new(mdns.Msg)
	m.SetQuestion("_services._dns-sd._udp.local.", mdns.TypePTR)
	if wire, err := m.Pack(); err == nil {
		_, _ = pc.WriteToUDP(wire, dst)
	}
}

func (s *Sniffer) listenSSDP(ctx context.Context) {
	ifi, _ := net.InterfaceByName(s.Iface)
	addr := &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}
	pc, err := net.ListenMulticastUDP("udp4", ifi, addr)
	if err != nil {
		return
	}
	defer pc.Close()
	go func() {
		<-ctx.Done()
		_ = pc.Close()
	}()
	// Gentle SSDP M-SEARCH so smart TVs/media streamers announce themselves.
	_, _ = pc.WriteToUDP([]byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n"), addr)

	buf := make([]byte, 8192)
	for ctx.Err() == nil {
		_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, src, rerr := pc.ReadFromUDP(buf)
		if rerr != nil {
			if ctx.Err() != nil || errors.Is(rerr, net.ErrClosed) {
				return
			}
			continue
		}
		if src == nil || src.IP == nil {
			continue
		}
		ip := ValidIPv4(src.IP.String())
		if ip == "" {
			continue
		}
		mac := s.lookupMAC(ip)
		if mac == "" {
			continue
		}
		if sig, ok := parseSSDP(buf[:n], mac, ip); ok {
			_, _ = s.Processor.ObserveSignals(ctx, []Signal{sig}, time.Now())
		}
	}
}
