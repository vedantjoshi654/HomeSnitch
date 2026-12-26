//go:build windows

package ebpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ErrUnsupported is only returned when neither Npcap nor IP Helper is usable.
var ErrUnsupported = errors.New("kernel datapath feature unavailable on this Windows configuration")

var (
	modWinIPHlp              = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable  = modWinIPHlp.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable  = modWinIPHlp.NewProc("GetExtendedUdpTable")
	procGetIfEntry2          = modWinIPHlp.NewProc("GetIfEntry2")
)

const (
	tcpTableOwnerPIDAll = 5
	udpTableOwnerPID    = 1
)

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

type mibUDPRowOwnerPID struct {
	LocalAddr uint32
	LocalPort uint32
	OwningPID uint32
}

type flowKeyWin struct {
	srcIP   uint32
	dstIP   uint32
	dstPort uint16
	proto   uint8
	dir     uint8
}

type flowValWin struct {
	packets  int64
	bytes    int64
	lastSeen time.Time
}

var defaultDoHIPSet = map[uint32]bool{
	0x01010101: true, 0x01000001: true,
	0x08080808: true, 0x08080404: true,
	0x09090909: true, 0x95707070: true,
	0x5e8c0e0e: true, 0x5e8c0f0f: true,
	0xd043dede: true, 0xd043dcdc: true,
}

// Manager implements Datapath on Windows with CGO_ENABLED=0 using:
// 1. Npcap (wpcap.dll) passive IPv4/TCP/UDP flow capture + anomaly events, OR
//    native Windows IP Helper socket/interface telemetry fallback.
// 2. Windows Filtering Platform (fwpuclnt.dll) with FWPM_SESSION_FLAG_DYNAMIC
//    for fail-safe per-IP quarantine and local-only blocking when elevated.
type Manager struct {
	cfg Config

	events chan Event
	stop   chan struct{}
	wg     sync.WaitGroup

	mu       sync.Mutex
	policies map[string]uint32
	flows    map[flowKeyWin]*flowValWin
	prev     map[flowKeyWin]flowValWin
	lastErr  error
	attached bool
	closed   bool
	mode     string

	wfp   *wfpEngine
	npcap uintptr

	pcapDLL      *windows.DLL
	procNextEx   *windows.Proc
	procClose    *windows.Proc
	closeOnce    sync.Once
	hostIPu32    uint32
	lanBaseu32   uint32
	lanMasku32   uint32
	prevInOctets uint64
	prevOutOcts  uint64
	hasIfOctets  bool
	ifIndex      uint32
}

// NewManager initializes the Windows datapath (WFP dynamic session + Npcap or
// native IP Helper flow telemetry). Never fails startup if admin/Npcap is
// absent — degrades cleanly to IP Helper monitoring so DNS & API always run.
func NewManager(cfg Config) (*Manager, error) {
	if cfg.Interface == "" {
		return nil, errors.New("datapath: interface is required")
	}
	if cfg.HostIP == nil || cfg.HostIP.To4() == nil {
		return nil, errors.New("datapath: host IPv4 is required")
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = 5 * time.Second
	}
	m := &Manager{
		cfg:        cfg,
		events:     make(chan Event, 256),
		stop:       make(chan struct{}),
		policies:   map[string]uint32{},
		flows:      map[flowKeyWin]*flowValWin{},
		prev:       map[flowKeyWin]flowValWin{},
		hostIPu32:  binary.BigEndian.Uint32(cfg.HostIP.To4()),
		attached:   true,
		mode:       "windows-iphelper",
	}
	if ifi, err := net.InterfaceByName(cfg.Interface); err == nil {
		m.ifIndex = uint32(ifi.Index)
	}
	if cfg.LANBase != nil && len(cfg.LANMask) == 4 {
		if b := cfg.LANBase.To4(); b != nil {
			m.lanBaseu32 = binary.BigEndian.Uint32(b)
			m.lanMasku32 = binary.BigEndian.Uint32(cfg.LANMask)
		}
	}

	var notes []string
	if wfp, err := openWFPDynamic(); err == nil {
		m.wfp = wfp
		m.mode = "windows-wfp"
	} else {
		notes = append(notes, "WFP enforcement inactive (run as Administrator to block packets): "+err.Error())
	}

	if err := m.tryOpenNpcap(); err == nil {
		if m.wfp != nil {
			m.mode = "windows-wfp+npcap"
		} else {
			m.mode = "windows-npcap"
		}
		m.wg.Add(1)
		go m.captureLoop()
	} else {
		notes = append(notes, "Npcap flow capture unavailable (using IP Helper socket/if counters)")
	}
	if len(notes) > 0 {
		m.lastErr = errors.New(notes[0])
	}
	return m, nil
}

// CleanupStaleFilters is a no-op on Windows when using dynamic WFP sessions
// (kernel deletes dynamic filters automatically on process exit).
func CleanupStaleFilters(string) error { return nil }

func (m *Manager) Mode() string     { return m.mode }
func (m *Manager) Attached() bool   { m.mu.Lock(); defer m.mu.Unlock(); return m.attached && !m.closed }
func (m *Manager) Enabled() bool    { return m.Attached() }
func (m *Manager) Events() <-chan Event { return m.events }

func (m *Manager) LastError() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastErr
}

func (m *Manager) SetPolicy(ip string, flags uint32) error {
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.To4() == nil {
		return fmt.Errorf("invalid IPv4 address %q", ip)
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return errors.New("windows datapath closed")
	}
	if flags == 0 {
		delete(m.policies, ip)
	} else {
		m.policies[ip] = flags
	}
	wfp := m.wfp
	m.mu.Unlock()

	if wfp != nil {
		if err := wfp.setPolicy(ip, flags); err != nil {
			m.mu.Lock()
			m.lastErr = err
			m.mu.Unlock()
			return err
		}
	}
	return nil
}

func (m *Manager) DeletePolicy(ip string) error { return m.SetPolicy(ip, 0) }

func (m *Manager) recordPacket(frame []byte, now time.Time) {
	if len(frame) < 34 {
		return
	}
	if binary.BigEndian.Uint16(frame[12:14]) != 0x0800 {
		return
	}
	ihl := int(frame[14]&0x0f) * 4
	if ihl < 20 || len(frame) < 14+ihl {
		return
	}
	proto := frame[23]
	srcIP := binary.BigEndian.Uint32(frame[26:30])
	dstIP := binary.BigEndian.Uint32(frame[30:34])
	var sport, dport uint16
	var tcpSynOnly bool
	if proto == 6 && len(frame) >= 14+ihl+14 {
		sport = binary.BigEndian.Uint16(frame[14+ihl : 14+ihl+2])
		dport = binary.BigEndian.Uint16(frame[14+ihl+2 : 14+ihl+4])
		fl := frame[14+ihl+13]
		tcpSynOnly = (fl&0x02 != 0) && (fl&0x10 == 0)
	} else if proto == 17 && len(frame) >= 14+ihl+8 {
		sport = binary.BigEndian.Uint16(frame[14+ihl : 14+ihl+2])
		dport = binary.BigEndian.Uint16(frame[14+ihl+2 : 14+ihl+4])
	}

	srcLocal := m.isLocalIPv4(srcIP)
	dstLocal := m.isLocalIPv4(dstIP)
	var dir uint8 = 1
	remotePort := dport
	if !srcLocal && dstLocal {
		dir = 0
		remotePort = sport
	}
	k := flowKeyWin{srcIP: srcIP, dstIP: dstIP, dstPort: remotePort, proto: proto, dir: dir}

	m.mu.Lock()
	if len(m.flows) > 65536 {
		// Evict oldest / reset excess gracefully to keep memory bounded.
		for fk, fv := range m.flows {
			if now.Sub(fv.lastSeen) > 60*time.Second {
				delete(m.flows, fk)
			}
			if len(m.flows) <= 49152 {
				break
			}
		}
	}
	fv := m.flows[k]
	if fv == nil {
		fv = &flowValWin{}
		m.flows[k] = fv
	}
	fv.packets++
	fv.bytes += int64(len(frame))
	fv.lastSeen = now
	srcIPStr := u32ToIPv4(srcIP)
	polFlags := m.policies[srcIPStr]
	m.mu.Unlock()

	if polFlags == 0 || srcIP == m.hostIPu32 || dstIP == m.hostIPu32 {
		return
	}
	if polFlags&8 != 0 { // FlagExtDNS
		if dport == 53 || dport == 853 || (dport == 443 && defaultDoHIPSet[dstIP]) {
			m.emitEvent(Event{
				TS: now, SrcIP: srcIPStr, DstIP: u32ToIPv4(dstIP),
				DstPort: dport, Proto: proto, Type: EventExternalDNS, DeviceIP: srcIPStr,
			})
		}
	}
	if polFlags&4 != 0 && srcIP != dstIP && isPrivateU32(dstIP) && !isNonUnicastU32(dstIP) && !isNonUnicastU32(srcIP) {
		isDHCP := proto == 17 && (sport == 67 || sport == 68 || dport == 67 || dport == 68)
		isProbe := (proto == 6 && tcpSynOnly) || (proto == 17 && !isDHCP && dport != 5353 && dport != 1900 && dport != 53)
		if isProbe {
			m.emitEvent(Event{
				TS: now, SrcIP: srcIPStr, DstIP: u32ToIPv4(dstIP),
				DstPort: dport, Proto: proto, Type: EventLateralProbe, DeviceIP: srcIPStr,
			})
		}
	}
}

func (m *Manager) emitEvent(ev Event) {
	select {
	case m.events <- ev:
	default:
	}
}

func (m *Manager) isLocalIPv4(ip uint32) bool {
	if m.lanMasku32 != 0 {
		return (ip & m.lanMasku32) == (m.lanBaseu32 & m.lanMasku32)
	}
	return ip == m.hostIPu32
}

// DrainTraffic returns traffic deltas since the previous tick. When Npcap is
// active, exact packet-level flow deltas are returned; otherwise Windows IP
// Helper connection/interface counters provide live socket visibility.
func (m *Manager) DrainTraffic(now time.Time) ([]FlowDelta, error) {
	if now.IsZero() {
		now = time.Now()
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, errors.New("windows datapath closed")
	}
	hasNpcap := m.npcap != 0
	if hasNpcap {
		out := make([]FlowDelta, 0, len(m.flows))
		next := make(map[flowKeyWin]flowValWin, len(m.flows))
		for k, v := range m.flows {
			cur := *v
			next[k] = cur
			var dPkts, dBytes int64
			if prev, ok := m.prev[k]; ok && cur.packets >= prev.packets && cur.bytes >= prev.bytes {
				dPkts = cur.packets - prev.packets
				dBytes = cur.bytes - prev.bytes
			} else {
				dPkts, dBytes = cur.packets, cur.bytes
			}
			if now.Sub(cur.lastSeen) > 120*time.Second {
				delete(m.flows, k)
			}
			if dPkts == 0 && dBytes == 0 {
				continue
			}
			src := u32ToIPv4(k.srcIP)
			dst := u32ToIPv4(k.dstIP)
			devIP, remIP := src, dst
			if k.dir == 0 {
				devIP, remIP = dst, src
			}
			out = append(out, FlowDelta{
				SrcIP: src, DstIP: dst, DstPort: k.dstPort, Proto: ProtoName(k.proto),
				Dir: k.dir, Bytes: dBytes, Packets: dPkts, LastSeen: cur.lastSeen,
				DeviceIP: devIP, RemoteIP: remIP,
			})
		}
		m.prev = next
		m.mu.Unlock()
		return out, nil
	}
	m.mu.Unlock()

	return m.sampleIPHelperFlows(now), nil
}

// sampleIPHelperFlows reads active Windows TCP sockets + interface byte deltas
// when Npcap is unavailable so Windows dashboards still show real live flows.
func (m *Manager) sampleIPHelperFlows(now time.Time) []FlowDelta {
	inDelta, outDelta := m.sampleInterfaceByteDelta()
	rows := readActiveTCPRows()
	if len(rows) == 0 && inDelta == 0 && outDelta == 0 {
		return nil
	}
	hostStr := m.cfg.HostIP.String()
	seen := map[string]FlowDelta{}
	for _, r := range rows {
		if r.State != 5 { // MIB_TCP_STATE_ESTAB
			continue
		}
		rem := u32LEToIPv4(r.RemoteAddr)
		if rem == "" || rem == "0.0.0.0" || rem == "127.0.0.1" {
			continue
		}
		dport := uint16(binary.BigEndian.Uint16([]byte{byte(r.RemotePort), byte(r.RemotePort >> 8)}))
		key := rem + ":" + fmt.Sprint(dport)
		if _, exists := seen[key]; !exists {
			seen[key] = FlowDelta{
				SrcIP: hostStr, DstIP: rem, DstPort: dport, Proto: "TCP",
				Dir: 1, Packets: 1, LastSeen: now, DeviceIP: hostStr, RemoteIP: rem,
			}
		}
	}
	out := make([]FlowDelta, 0, len(seen)+2)
	if len(seen) > 0 {
		perOut := outDelta / int64(len(seen))
		perIn := inDelta / int64(len(seen))
		first := true
		for _, fd := range seen {
			fd.Bytes = perOut
			if first {
				fd.Bytes += outDelta % int64(len(seen))
			}
			out = append(out, fd)
			if perIn > 0 || (first && inDelta > 0) {
				inFlow := fd
				inFlow.Dir = 0
				inFlow.Bytes = perIn
				if first {
					inFlow.Bytes += inDelta % int64(len(seen))
				}
				out = append(out, inFlow)
			}
			first = false
		}
	}
	return out
}

type mibIfRow2 struct {
	InterfaceLuid               uint64
	InterfaceIndex              uint32
	InterfaceGuid               windows.GUID
	Alias                       [257]uint16
	Description                 [257]uint16
	PhysicalAddressLength       uint32
	PhysicalAddress             [32]byte
	PermanentPhysicalAddress    [32]byte
	Mtu                         uint32
	Type                        uint32
	TunnelType                  uint32
	MediaType                   uint32
	PhysicalMediumType          uint32
	AccessType                  uint32
	DirectionType               uint32
	InterfaceAndOperStatusFlags uint8
	_                           [3]byte
	OperStatus                  uint32
	AdminStatus                 uint32
	MediaConnectState           uint32
	NetworkGuid                 windows.GUID
	ConnectionType              uint32
	_                           uint32
	TransmitLinkSpeed           uint64
	ReceiveLinkSpeed            uint64
	InOctets                    uint64
	InUcastPkts                 uint64
	InNUcastPkts                uint64
	InDiscards                  uint64
	InErrors                    uint64
	InUnknownProtos             uint64
	InUcastOctets               uint64
	InMulticastOctets           uint64
	InBroadcastOctets           uint64
	OutOctets                   uint64
	OutUcastPkts                uint64
	OutNUcastPkts               uint64
	OutDiscards                 uint64
	OutErrors                   uint64
	OutUcastOctets              uint64
	OutMulticastOctets          uint64
	OutBroadcastOctets          uint64
	OutQLen                     uint64
}

func (m *Manager) sampleInterfaceByteDelta() (inDelta, outDelta int64) {
	if m.ifIndex == 0 {
		return 0, 0
	}
	var row mibIfRow2
	row.InterfaceIndex = m.ifIndex
	r1, _, _ := procGetIfEntry2.Call(uintptr(unsafe.Pointer(&row)))
	if r1 != 0 {
		return 0, 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.hasIfOctets && row.InOctets >= m.prevInOctets && row.OutOctets >= m.prevOutOcts {
		inDelta = int64(row.InOctets - m.prevInOctets)
		outDelta = int64(row.OutOctets - m.prevOutOcts)
	}
	m.prevInOctets = row.InOctets
	m.prevOutOcts = row.OutOctets
	m.hasIfOctets = true
	return inDelta, outDelta
}

func readActiveTCPRows() []mibTCPRowOwnerPID {
	var size uint32
	r1, _, _ := procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, windows.AF_INET, tcpTableOwnerPIDAll, 0)
	if r1 != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) || size < 4 {
		return nil
	}
	buf := make([]byte, size)
	r1, _, _ = procGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, windows.AF_INET, tcpTableOwnerPIDAll, 0)
	if r1 != 0 || len(buf) < 4 {
		return nil
	}
	n := int(binary.LittleEndian.Uint32(buf[0:4]))
	rowSize := int(unsafe.Sizeof(mibTCPRowOwnerPID{}))
	if n <= 0 || len(buf) < 4+n*rowSize {
		return nil
	}
	out := make([]mibTCPRowOwnerPID, n)
	for i := 0; i < n; i++ {
		out[i] = *(*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[4+i*rowSize]))
	}
	return out
}

func (m *Manager) Close() error {
	if m == nil {
		return nil
	}
	m.closeOnce.Do(func() {
		close(m.stop)
		m.mu.Lock()
		m.closed = true
		m.attached = false
		h := m.npcap
		m.npcap = 0
		pClose := m.procClose
		wfp := m.wfp
		m.wfp = nil
		m.mu.Unlock()
		if h != 0 && pClose != nil {
			pClose.Call(h)
		}
		m.wg.Wait()
		if wfp != nil {
			_ = wfp.close()
		}
		close(m.events)
	})
	return nil
}

// ---------- Npcap DLL dynamic flow reader (zero CGO) ----------

type pcapIfWin struct {
	Next        *pcapIfWin
	Name        *byte
	Description *byte
	Addresses   *pcapAddrWin
	Flags       uint32
}

type pcapAddrWin struct {
	Next      *pcapAddrWin
	Addr      *rawSockaddrWin
	Netmask   *rawSockaddrWin
	Broadaddr *rawSockaddrWin
	Dstaddr   *rawSockaddrWin
}

type rawSockaddrWin struct {
	Family uint16
	Data   [14]byte
}

type pcapPkthdrWin struct {
	TSSec  int32
	TSUsec int32
	Caplen uint32
	Len    uint32
}

func (m *Manager) tryOpenNpcap() error {
	sysDir, err := windows.GetSystemDirectory()
	if err != nil {
		sysDir = `C:\Windows\System32`
	}
	candidates := []string{
		filepath.Join(sysDir, "Npcap", "wpcap.dll"),
		filepath.Join(sysDir, "wpcap.dll"),
		"wpcap.dll",
	}
	var dll *windows.DLL
	for _, path := range candidates {
		if path != "wpcap.dll" {
			if _, stErr := os.Stat(path); stErr != nil {
				continue
			}
		}
		if d, lErr := windows.LoadDLL(path); lErr == nil {
			dll = d
			break
		}
	}
	if dll == nil {
		return errors.New("wpcap.dll not installed")
	}
	pFind, err := dll.FindProc("pcap_findalldevs")
	if err != nil {
		return err
	}
	pFree, err := dll.FindProc("pcap_freealldevs")
	if err != nil {
		return err
	}
	pOpen, err := dll.FindProc("pcap_open_live")
	if err != nil {
		return err
	}
	pNext, err := dll.FindProc("pcap_next_ex")
	if err != nil {
		return err
	}
	pClose, err := dll.FindProc("pcap_close")
	if err != nil {
		return err
	}

	var alldevs *pcapIfWin
	errbuf := make([]byte, 256)
	r1, _, _ := pFind.Call(uintptr(unsafe.Pointer(&alldevs)), uintptr(unsafe.Pointer(&errbuf[0])))
	if int32(r1) != 0 || alldevs == nil {
		return fmt.Errorf("pcap_findalldevs: %s", cStr(errbuf))
	}
	defer pFree.Call(uintptr(unsafe.Pointer(alldevs)))

	target := m.cfg.HostIP.To4()
	var matched *byte
	for d := alldevs; d != nil; d = d.Next {
		for a := d.Addresses; a != nil; a = a.Next {
			if a.Addr == nil || a.Addr.Family != windows.AF_INET {
				continue
			}
			ip := net.IPv4(a.Addr.Data[2], a.Addr.Data[3], a.Addr.Data[4], a.Addr.Data[5])
			if ip.Equal(target) {
				matched = d.Name
				break
			}
		}
		if matched != nil {
			break
		}
	}
	if matched == nil {
		return fmt.Errorf("no Npcap adapter for %s", target)
	}
	clear(errbuf)
	h, _, _ := pOpen.Call(
		uintptr(unsafe.Pointer(matched)),
		uintptr(65536),
		uintptr(1),
		uintptr(250),
		uintptr(unsafe.Pointer(&errbuf[0])),
	)
	if h == 0 {
		return fmt.Errorf("pcap_open_live: %s", cStr(errbuf))
	}
	m.pcapDLL = dll
	m.procNextEx = pNext
	m.procClose = pClose
	m.npcap = h
	return nil
}

func (m *Manager) captureLoop() {
	defer m.wg.Done()
	buf := make([]byte, 65536)
	for {
		select {
		case <-m.stop:
			return
		default:
		}
		m.mu.Lock()
		h := m.npcap
		closed := m.closed
		m.mu.Unlock()
		if closed || h == 0 {
			return
		}
		var hdr *pcapPkthdrWin
		var dataPtr *byte
		r1, _, _ := m.procNextEx.Call(h, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&dataPtr)))
		res := int32(r1)
		if res == 0 {
			continue
		}
		if res != 1 || hdr == nil || dataPtr == nil {
			return
		}
		n := int(hdr.Caplen)
		if n > len(buf) {
			n = len(buf)
		}
		copy(buf[:n], unsafe.Slice(dataPtr, n))
		m.recordPacket(buf[:n], time.Now())
	}
}

func cStr(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		return string(b[:idx])
	}
	return string(b)
}

func u32ToIPv4(v uint32) string {
	return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v)).String()
}

func u32LEToIPv4(v uint32) string {
	return net.IPv4(byte(v), byte(v>>8), byte(v>>16), byte(v>>24)).String()
}

func isPrivateU32(ip uint32) bool {
	return (ip&0xFF000000) == 0x0A000000 ||
		(ip&0xFFF00000) == 0xAC100000 ||
		(ip&0xFFFF0000) == 0xC0A80000 ||
		(ip&0xFFFF0000) == 0xA9FE0000 ||
		(ip&0xF0000000) == 0xE0000000 ||
		ip == 0xFFFFFFFF
}

func isNonUnicastU32(ip uint32) bool {
	return (ip&0xF0000000) == 0xE0000000 || ip == 0xFFFFFFFF || ip == 0
}
