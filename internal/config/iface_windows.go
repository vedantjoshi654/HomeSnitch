//go:build windows

package config

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modIPHlpAPI      = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetBestRoute = modIPHlpAPI.NewProc("GetBestRoute")
)

type mibIPForwardRow struct {
	ForwardDest      uint32
	ForwardMask      uint32
	ForwardPolicy    uint32
	ForwardNextHop   uint32
	ForwardIfIndex   uint32
	ForwardType      uint32
	ForwardProto     uint32
	ForwardAge       uint32
	ForwardNextHopAS uint32
	ForwardMetric1   uint32
	ForwardMetric2   uint32
	ForwardMetric3   uint32
	ForwardMetric4   uint32
	ForwardMetric5   uint32
}

func bestRouteFor(dstIP net.IP) (mibIPForwardRow, bool) {
	var row mibIPForwardRow
	ip4 := dstIP.To4()
	if ip4 == nil {
		return row, false
	}
	dst := binary.LittleEndian.Uint32(ip4)
	r1, _, _ := procGetBestRoute.Call(
		uintptr(dst),
		0,
		uintptr(unsafe.Pointer(&row)),
	)
	return row, r1 == 0
}

// DetectInterface picks the interface carrying the default IPv4 route,
// falling back to the first active non-loopback IPv4 interface.
func DetectInterface() (string, error) {
	if row, ok := bestRouteFor(net.IPv4(1, 1, 1, 1)); ok && row.ForwardIfIndex > 0 {
		if ifi, err := net.InterfaceByIndex(int(row.ForwardIfIndex)); err == nil {
			if ifi.Flags&net.FlagUp != 0 && ifi.Flags&net.FlagLoopback == 0 {
				if addrs, err := DetectHostIPs(ifi.Name); err == nil && len(addrs) > 0 {
					return ifi.Name, nil
				}
			}
		}
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagLoopback != 0 || ifi.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if ip4 := ipn.IP.To4(); ip4 != nil && !ip4.IsLinkLocalUnicast() {
					return ifi.Name, nil
				}
			}
		}
	}
	return "", errors.New("no active IPv4 interface found")
}

// DetectHostIPs returns IPv4 addresses assigned to the interface.
func DetectHostIPs(iface string) ([]net.IP, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, fmt.Errorf("lookup interface %q: %w", iface, err)
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return nil, err
	}
	var out []net.IP
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if ip4 := ipn.IP.To4(); ip4 != nil {
				out = append(out, ip4)
			}
		}
	}
	return out, nil
}

// PrimarySubnet returns the interface's primary global/private IPv4 subnet.
func PrimarySubnet(iface string) *net.IPNet {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip4 := ipn.IP.To4()
		if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() {
			continue
		}
		return &net.IPNet{IP: ip4, Mask: ipn.Mask}
	}
	return nil
}

// DefaultGateway returns the IPv4 default gateway address via Windows IP Helper.
func DefaultGateway() net.IP {
	row, ok := bestRouteFor(net.IPv4(1, 1, 1, 1))
	if !ok || row.ForwardNextHop == 0 {
		return nil
	}
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], row.ForwardNextHop)
	return net.IPv4(b[0], b[1], b[2], b[3])
}
