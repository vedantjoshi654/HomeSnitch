package discovery

import (
	_ "embed"
	"strings"
	"sync"
)

// manuf.txt is the Wireshark-generated IEEE manufacturer registry:
// https://www.wireshark.org/download/automated/data/manuf (24/28/36-bit blocks).
// Only /24 (XX:XX:XX) entries are indexed for OUI lookup.
//
//go:embed data/manuf.txt
var manufData string

var (
	ouiOnce sync.Once
	ouiMap  map[string]string
)

func loadOUI() {
	ouiMap = make(map[string]string, 40000)
	for _, line := range strings.Split(manufData, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) < 3 {
			continue
		}
		prefix := strings.TrimSpace(cols[0])
		// Only classic /24 OUIs apply to the first three octets.
		if len(prefix) != 8 || prefix[2] != ':' || prefix[5] != ':' {
			continue
		}
		key := strings.ToUpper(strings.ReplaceAll(prefix, ":", ""))
		vendor := strings.TrimSpace(cols[2])
		if vendor == "" {
			vendor = strings.TrimSpace(cols[1])
		}
		if vendor != "" && vendor != "00:00:00" {
			ouiMap[key] = vendor
		}
	}
}

// LookupVendor resolves the IEEE OUI registry vendor for a MAC. Locally
// administered (randomized) addresses return "Unknown" because no OUI applies.
func LookupVendor(mac string) string {
	m := NormalizeMAC(mac)
	if m == "" || IsLocallyAdministered(m) {
		return "Unknown"
	}
	ouiOnce.Do(loadOUI)
	key := strings.ToUpper(strings.ReplaceAll(m[:8], ":", ""))
	if v, ok := ouiMap[key]; ok {
		return v
	}
	return "Unknown"
}

// OUIEntryCount reports how many /24 prefixes are loaded (diagnostics/tests).
func OUIEntryCount() int {
	ouiOnce.Do(loadOUI)
	return len(ouiMap)
}
