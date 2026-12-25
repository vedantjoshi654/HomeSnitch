// Package discovery passively inspects LAN frames (ARP, DHCP, mDNS, SSDP),
// fingerprints hosts, assigns deterministic policy classes, and suggests
// randomized-MAC merges without ever auto-merging destructively.
package discovery

import (
	"fmt"
	"net"
	"strings"
)

// NormalizeMAC returns a lower-case, colon-separated MAC address. It accepts
// "aa:bb:cc:dd:ee:ff", "AA-BB-CC-DD-EE-FF", and bare 12-hex forms.
func NormalizeMAC(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.NewReplacer("-", ":", ".", ":").Replace(s)
	if len(s) == 12 && !strings.Contains(s, ":") {
		s = s[0:2] + ":" + s[2:4] + ":" + s[4:6] + ":" + s[6:8] + ":" + s[8:10] + ":" + s[10:12]
	}
	if _, err := net.ParseMAC(s); err != nil {
		return ""
	}
	return s
}

// IsValidUnicastMAC reports whether s normalizes to a non-zero, non-broadcast,
// non-multicast MAC.
func IsValidUnicastMAC(s string) bool {
	m := NormalizeMAC(s)
	if m == "" || m == "00:00:00:00:00:00" || m == "ff:ff:ff:ff:ff:ff" {
		return false
	}
	hw, err := net.ParseMAC(m)
	if err != nil || len(hw) != 6 {
		return false
	}
	return hw[0]&0x01 == 0
}

// IsLocallyAdministered reports whether the MAC's U/L bit is set, which is the
// signature of randomized/private Wi-Fi addresses.
func IsLocallyAdministered(mac string) bool {
	hw, err := net.ParseMAC(NormalizeMAC(mac))
	if err != nil || len(hw) != 6 {
		return false
	}
	return hw[0]&0x02 != 0
}

// ValidIPv4 returns the dotted-quad form of a usable unicast host address, or
// "" for empty, unspecified, multicast, broadcast, or invalid input.
func ValidIPv4(s string) string {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return ""
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return ""
	}
	if ip4.IsUnspecified() || ip4.IsMulticast() || ip4.Equal(net.IPv4bcast) {
		return ""
	}
	return ip4.String()
}

// FormatMAC converts a 6-byte hardware address to lower-case colon form.
func FormatMAC(b []byte) string {
	if len(b) != 6 {
		return ""
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}
