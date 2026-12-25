//go:build linux

package config

import (
	"fmt"
	"net"

	"github.com/vishvananda/netlink"
)

// DetectInterface returns the interface carrying the default IPv4 route.
func DetectInterface() (string, error) {
	routes, err := netlink.RouteList(nil, netlink.FAMILY_V4)
	if err != nil {
		return "", err
	}
	for _, r := range routes {
		if r.Dst == nil && r.LinkIndex > 0 {
			link, err := netlink.LinkByIndex(r.LinkIndex)
			if err != nil {
				return "", err
			}
			return link.Attrs().Name, nil
		}
	}
	return "", fmt.Errorf("no default IPv4 route found")
}

// DetectHostIPs returns IPv4 addresses assigned to the interface.
func DetectHostIPs(iface string) ([]net.IP, error) {
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return nil, err
	}
	addrs, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil {
		return nil, err
	}
	out := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if a.IP != nil {
			out = append(out, a.IP.To4())
		}
	}
	return out, nil
}

// PrimarySubnet returns the interface's primary IPv4 network, or nil when the
// interface has no global IPv4 address (for example a test veth without one).
func PrimarySubnet(iface string) *net.IPNet {
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return nil
	}
	addrs, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		if a.IP == nil || a.IPNet == nil || a.IP.IsLoopback() || a.IP.IsLinkLocalUnicast() {
			continue
		}
		return &net.IPNet{IP: a.IP.To4(), Mask: a.IPNet.Mask}
	}
	return nil
}
