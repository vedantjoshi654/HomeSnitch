//go:build !linux && !windows

package config

import (
	"errors"
	"net"
)

// ErrUnsupportedPlatform is returned by Linux-only network discovery helpers.
var ErrUnsupportedPlatform = errors.New("only supported on Linux")

// DetectInterface picks the first non-loopback interface with an IPv4 address.
func DetectInterface() (string, error) {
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
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
				return ifi.Name, nil
			}
		}
	}
	return "", ErrUnsupportedPlatform
}

// DetectHostIPs returns IPv4 addresses assigned to the interface.
func DetectHostIPs(iface string) ([]net.IP, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return nil, err
	}
	var out []net.IP
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
			out = append(out, ipn.IP.To4())
		}
	}
	return out, nil
}

// PrimarySubnet returns nil on non-Linux hosts.
func PrimarySubnet(string) *net.IPNet { return nil }
