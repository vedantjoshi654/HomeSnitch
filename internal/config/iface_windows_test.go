//go:build windows

package config

import (
	"testing"
)

func TestWindowsInterfaceDetection(t *testing.T) {
	ifi, err := DetectInterface()
	if err != nil {
		t.Skipf("no active IPv4 interface on host: %v", err)
	}
	ips, err := DetectHostIPs(ifi)
	if err != nil || len(ips) == 0 {
		t.Fatalf("DetectHostIPs(%q) = %v, err=%v", ifi, ips, err)
	}
	if sub := PrimarySubnet(ifi); sub == nil {
		t.Fatalf("PrimarySubnet(%q) = nil, expected valid IPv4 subnet", ifi)
	}
}
