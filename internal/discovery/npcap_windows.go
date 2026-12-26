//go:build windows

package discovery

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	npcapOnce sync.Once
	npcapErr  error
	npcapDLL  *windows.DLL

	procPcapFindAllDevs *windows.Proc
	procPcapFreeAllDevs *windows.Proc
	procPcapOpenLive    *windows.Proc
	procPcapNextEx      *windows.Proc
	procPcapClose       *windows.Proc
	procPcapSendPacket  *windows.Proc
)

type pcapIf struct {
	Next        *pcapIf
	Name        *byte
	Description *byte
	Addresses   *pcapAddr
	Flags       uint32
}

type pcapAddr struct {
	Next      *pcapAddr
	Addr      *rawSockaddr
	Netmask   *rawSockaddr
	Broadaddr *rawSockaddr
	Dstaddr   *rawSockaddr
}

type rawSockaddr struct {
	Family uint16
	Data   [14]byte
}

// Windows struct timeval uses 32-bit longs (LLP64), so pcap_pkthdr is 16 bytes.
type pcapPkthdr struct {
	TSSec  int32
	TSUsec int32
	Caplen uint32
	Len    uint32
}

func initNpcap() error {
	npcapOnce.Do(func() {
		sysDir, err := windows.GetSystemDirectory()
		if err != nil {
			sysDir = `C:\Windows\System32`
		}
		candidates := []string{
			filepath.Join(sysDir, "Npcap", "wpcap.dll"),
			filepath.Join(sysDir, "wpcap.dll"),
			"wpcap.dll",
		}
		var loaded *windows.DLL
		var lastErr error
		for _, path := range candidates {
			if path != "wpcap.dll" {
				if _, stErr := os.Stat(path); stErr != nil {
					continue
				}
			}
			dll, lErr := windows.LoadDLL(path)
			if lErr == nil {
				loaded = dll
				break
			}
			lastErr = lErr
		}
		if loaded == nil {
			if lastErr == nil {
				lastErr = errors.New("wpcap.dll (Npcap) not found")
			}
			npcapErr = lastErr
			return
		}
		npcapDLL = loaded
		mustProc := func(name string) (*windows.Proc, error) {
			p, perr := loaded.FindProc(name)
			if perr != nil {
				return nil, fmt.Errorf("wpcap.dll missing %s: %w", name, perr)
			}
			return p, nil
		}
		if procPcapFindAllDevs, err = mustProc("pcap_findalldevs"); err != nil {
			npcapErr = err
			return
		}
		if procPcapFreeAllDevs, err = mustProc("pcap_freealldevs"); err != nil {
			npcapErr = err
			return
		}
		if procPcapOpenLive, err = mustProc("pcap_open_live"); err != nil {
			npcapErr = err
			return
		}
		if procPcapNextEx, err = mustProc("pcap_next_ex"); err != nil {
			npcapErr = err
			return
		}
		if procPcapClose, err = mustProc("pcap_close"); err != nil {
			npcapErr = err
			return
		}
		procPcapSendPacket, _ = loaded.FindProc("pcap_sendpacket")
	})
	return npcapErr
}

// NpcapHandle wraps a live pcap_t handle opened via wpcap.dll with zero CGO.
type NpcapHandle struct {
	mu     sync.Mutex
	handle uintptr
	closed bool
}

// OpenNpcapByIface opens the Npcap device matching the IPv4 address of ifaceName.
func OpenNpcapByIface(ifaceName string, timeoutMs int) (*NpcapHandle, error) {
	if err := initNpcap(); err != nil {
		return nil, err
	}
	ifi, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, err
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return nil, err
	}
	var targetIPs []net.IP
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if ip4 := ipn.IP.To4(); ip4 != nil {
				targetIPs = append(targetIPs, ip4)
			}
		}
	}
	if len(targetIPs) == 0 {
		return nil, fmt.Errorf("interface %q has no IPv4 address", ifaceName)
	}

	var alldevs *pcapIf
	errbuf := make([]byte, 256)
	r1, _, _ := procPcapFindAllDevs.Call(uintptr(unsafe.Pointer(&alldevs)), uintptr(unsafe.Pointer(&errbuf[0])))
	if int32(r1) != 0 || alldevs == nil {
		return nil, fmt.Errorf("pcap_findalldevs: %s", cString(errbuf))
	}
	defer procPcapFreeAllDevs.Call(uintptr(unsafe.Pointer(alldevs)))

	var matchedDev *byte
	for d := alldevs; d != nil; d = d.Next {
		for a := d.Addresses; a != nil; a = a.Next {
			if a.Addr == nil || a.Addr.Family != windows.AF_INET {
				continue
			}
			ip := net.IPv4(a.Addr.Data[2], a.Addr.Data[3], a.Addr.Data[4], a.Addr.Data[5])
			for _, want := range targetIPs {
				if ip.Equal(want) {
					matchedDev = d.Name
					break
				}
			}
			if matchedDev != nil {
				break
			}
		}
		if matchedDev != nil {
			break
		}
	}
	if matchedDev == nil {
		return nil, fmt.Errorf("no Npcap adapter matched interface %q", ifaceName)
	}
	if timeoutMs <= 0 {
		timeoutMs = 250
	}
	clear(errbuf)
	h, _, _ := procPcapOpenLive.Call(
		uintptr(unsafe.Pointer(matchedDev)),
		uintptr(65536),
		uintptr(1), // promiscuous
		uintptr(timeoutMs),
		uintptr(unsafe.Pointer(&errbuf[0])),
	)
	if h == 0 {
		return nil, fmt.Errorf("pcap_open_live: %s", cString(errbuf))
	}
	return &NpcapHandle{handle: h}, nil
}

// NextPacket reads the next raw Ethernet frame (up to 65536 bytes).
// Returns (nil, false, nil) on read timeout.
func (h *NpcapHandle) NextPacket(dst []byte) ([]byte, bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || h.handle == 0 {
		return nil, false, net.ErrClosed
	}
	var hdr *pcapPkthdr
	var dataPtr *byte
	r1, _, _ := procPcapNextEx.Call(
		h.handle,
		uintptr(unsafe.Pointer(&hdr)),
		uintptr(unsafe.Pointer(&dataPtr)),
	)
	res := int32(r1)
	switch {
	case res == 0:
		return nil, false, nil // timeout
	case res == 1 && hdr != nil && dataPtr != nil:
		n := int(hdr.Caplen)
		if n <= 0 {
			return nil, false, nil
		}
		if n > len(dst) {
			n = len(dst)
		}
		src := unsafe.Slice(dataPtr, n)
		copy(dst[:n], src)
		return dst[:n], true, nil
	case res == -2:
		return nil, false, errors.New("pcap EOF")
	default:
		return nil, false, fmt.Errorf("pcap_next_ex failed (%d)", res)
	}
}

// SendPacket transmits a raw Ethernet frame via Npcap when available.
func (h *NpcapHandle) SendPacket(frame []byte) error {
	if len(frame) == 0 {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || h.handle == 0 {
		return net.ErrClosed
	}
	if procPcapSendPacket == nil {
		return errors.New("pcap_sendpacket unavailable")
	}
	r1, _, _ := procPcapSendPacket.Call(
		h.handle,
		uintptr(unsafe.Pointer(&frame[0])),
		uintptr(len(frame)),
	)
	if int32(r1) != 0 {
		return errors.New("pcap_sendpacket failed")
	}
	return nil
}

// Close closes the Npcap handle.
func (h *NpcapHandle) Close() error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || h.handle == 0 {
		return nil
	}
	h.closed = true
	procPcapClose.Call(h.handle)
	h.handle = 0
	return nil
}

func cString(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		return string(b[:idx])
	}
	return string(b)
}

// FrameLooksInteresting quickly filters raw Ethernet frames before passing
// them to gopacket so bulk TCP streams don't allocate on Windows.
func FrameLooksInteresting(frame []byte) bool {
	if len(frame) < 14 {
		return false
	}
	eth := binary.BigEndian.Uint16(frame[12:14])
	if eth == 0x0806 { // ARP
		return true
	}
	if eth != 0x0800 || len(frame) < 34 { // IPv4
		return false
	}
	if frame[23] != 17 { // UDP
		return false
	}
	ihl := int(frame[14]&0x0f) * 4
	if ihl < 20 || len(frame) < 14+ihl+8 {
		return false
	}
	sport := binary.BigEndian.Uint16(frame[14+ihl : 14+ihl+2])
	dport := binary.BigEndian.Uint16(frame[14+ihl+2 : 14+ihl+4])
	switch dport {
	case 67, 68, 5353, 1900:
		return true
	}
	switch sport {
	case 67, 68, 5353, 1900:
		return true
	}
	return false
}
