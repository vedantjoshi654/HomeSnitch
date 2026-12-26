package discovery

import (
	"encoding/binary"
	"net"
	"sort"
	"strings"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/miekg/dns"
)

// SignalKind identifies the protocol that produced a discovery signal.
type SignalKind string

const (
	SignalARP  SignalKind = "arp"
	SignalDHCP SignalKind = "dhcp"
	SignalMDNS SignalKind = "mdns"
	SignalSSDP SignalKind = "ssdp"
)

// Signal is one protocol-level observation parsed from a captured frame.
type Signal struct {
	Kind            SignalKind `json:"kind"`
	MAC             string     `json:"mac"`
	IP              string     `json:"ip,omitempty"`
	Hostname        string     `json:"hostname,omitempty"`
	DHCPFingerprint string     `json:"dhcp_fingerprint,omitempty"`
	DHCPVendorClass string     `json:"dhcp_vendor_class,omitempty"`
	MDNSServices    []string   `json:"mdns_services,omitempty"`
	SSDPServer      string     `json:"ssdp_server,omitempty"`
	SSDPType        string     `json:"ssdp_type,omitempty"`
}

// ParseFrame decodes one Ethernet frame into zero or more discovery signals.
// Malformed or unrelated frames return nil; the sniffer never panics on
// untrusted packet data.
func ParseFrame(frame []byte) []Signal {
	if len(frame) < 14 {
		return nil
	}
	pkt := gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.Default)
	eth, _ := pkt.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
	if eth == nil {
		return nil
	}
	srcMAC := NormalizeMAC(eth.SrcMAC.String())
	var ipSrc string
	if ipLayer := pkt.Layer(layers.LayerTypeIPv4); ipLayer != nil {
		if ip, ok := ipLayer.(*layers.IPv4); ok {
			ipSrc = ValidIPv4(ip.SrcIP.String())
		}
	}

	var out []Signal
	if arpLayer := pkt.Layer(layers.LayerTypeARP); arpLayer != nil {
		arp, _ := arpLayer.(*layers.ARP)
		if arp != nil && len(arp.SourceHwAddress) == 6 && len(arp.SourceProtAddress) == 4 {
			mac := NormalizeMAC(FormatMAC(arp.SourceHwAddress))
			ip := ValidIPv4(net.IP(arp.SourceProtAddress).String())
			if IsValidUnicastMAC(mac) && ip != "" {
				out = append(out, Signal{Kind: SignalARP, MAC: mac, IP: ip})
			}
		}
	}

	udp, _ := pkt.Layer(layers.LayerTypeUDP).(*layers.UDP)
	if udp == nil {
		return out
	}
	payload := udp.Payload
	if len(payload) == 0 {
		if app := pkt.ApplicationLayer(); app != nil {
			payload = app.Payload()
		}
	}
	sport, dport := uint16(udp.SrcPort), uint16(udp.DstPort)
	switch {
	case sport == 67 || sport == 68 || dport == 67 || dport == 68:
		if sig, ok := parseDHCP(payload, srcMAC); ok {
			out = append(out, sig)
		}
	case sport == 5353 || dport == 5353:
		out = append(out, parseMDNS(payload, srcMAC, ipSrc)...)
	case sport == 1900 || dport == 1900:
		if sig, ok := parseSSDP(payload, srcMAC, ipSrc); ok {
			out = append(out, sig)
		}
	}
	return out
}

// DHCPInfo is decoded from a BOOTP/DHCP payload.
type DHCPInfo struct {
	MAC         string
	IP          string
	Hostname    string
	Fingerprint string
	VendorClass string
	MessageType byte
	RequestedIP string
}

// ParseDHCPPayload decodes the BOOTP fixed header plus options 12, 50, 53, 55,
// and 60 from a DHCP/BOOTP UDP payload.
func ParseDHCPPayload(payload []byte) (DHCPInfo, bool) {
	var info DHCPInfo
	if len(payload) < 240 {
		return info, false
	}
	// Magic cookie 99.130.83.99.
	if payload[236] != 99 || payload[237] != 130 || payload[238] != 83 || payload[239] != 99 {
		return info, false
	}
	info.MAC = NormalizeMAC(FormatMAC(payload[28:34]))
	op := payload[0]
	ciaddr := ValidIPv4(net.IP(payload[12:16]).String())
	yiaddr := ValidIPv4(net.IP(payload[16:20]).String())
	switch op {
	case 2: // BOOTREPLY
		info.IP = yiaddr
	default:
		if ciaddr != "" {
			info.IP = ciaddr
		}
	}
	options := payload[240:]
	var fp []string
	for i := 0; i < len(options); {
		code := options[i]
		i++
		if code == 0 {
			continue
		}
		if code == 255 {
			break
		}
		if i >= len(options) {
			break
		}
		n := int(options[i])
		i++
		if n == 0 || i+n > len(options) {
			break
		}
		val := options[i : i+n]
		i += n
		switch code {
		case 12:
			info.Hostname = sanitizeHostname(string(val))
		case 50:
			if len(val) == 4 {
				info.RequestedIP = ValidIPv4(net.IP(val).String())
			}
		case 53:
			if len(val) >= 1 {
				info.MessageType = val[0]
			}
		case 55:
			fp = fp[:0]
			for _, b := range val {
				fp = append(fp, itoa(int(b)))
			}
			info.Fingerprint = strings.Join(fp, ",")
		case 60:
			info.VendorClass = sanitizeText(string(val))
		}
	}
	if info.IP == "" && info.RequestedIP != "" {
		info.IP = info.RequestedIP
	}
	return info, true
}

func parseDHCP(payload []byte, ethMAC string) (Signal, bool) {
	info, ok := ParseDHCPPayload(payload)
	if !ok {
		return Signal{}, false
	}
	mac := info.MAC
	if !IsValidUnicastMAC(mac) {
		mac = ethMAC
	}
	if !IsValidUnicastMAC(mac) {
		return Signal{}, false
	}
	return Signal{
		Kind: SignalDHCP, MAC: mac, IP: info.IP, Hostname: info.Hostname,
		DHCPFingerprint: info.Fingerprint, DHCPVendorClass: info.VendorClass,
	}, true
}

func parseMDNS(payload []byte, srcMAC, ipSrc string) []Signal {
	if !IsValidUnicastMAC(srcMAC) || len(payload) < 12 {
		return nil
	}
	var msg dns.Msg
	if err := msg.Unpack(payload); err != nil {
		return nil
	}
	services := map[string]struct{}{}
	hosts := map[string]struct{}{}
	txtHint := ""
	hasFriendly := false
	addName := func(name string) {
		if svc, ok := serviceName(name); ok {
			services[svc] = struct{}{}
			return
		}
		if host, ok := localHostname(name); ok {
			hosts[host] = struct{}{}
		}
	}
	for _, q := range msg.Question {
		addName(q.Name)
	}
	for _, rr := range append(append(append([]dns.RR{}, msg.Answer...), msg.Ns...), msg.Extra...) {
		addName(rr.Header().Name)
		switch v := rr.(type) {
		case *dns.PTR:
			addName(v.Ptr)
		case *dns.SRV:
			addName(v.Target)
		case *dns.TXT:
			for _, kv := range v.Txt {
				k, val, ok := strings.Cut(kv, "=")
				if !ok {
					continue
				}
				val = sanitizeText(val)
				if val == "" {
					continue
				}
				switch strings.ToLower(strings.TrimSpace(k)) {
				case "fn", "ty":
					if !hasFriendly || len(val) > len(txtHint) {
						txtHint = val
						hasFriendly = true
					}
				case "md", "model":
					if txtHint == "" {
						txtHint = val
					}
				}
			}
		}
	}
	if len(services) == 0 && len(hosts) == 0 && txtHint == "" {
		return nil
	}
	svcList := make([]string, 0, len(services))
	for s := range services {
		svcList = append(svcList, s)
	}
	sort.Strings(svcList)
	hostList := make([]string, 0, len(hosts))
	for h := range hosts {
		hostList = append(hostList, h)
	}
	sort.Strings(hostList)
	// Prefer a human-looking host label over reverse names.
	host := ""
	for _, h := range hostList {
		if len(h) > len(host) {
			host = h
		}
	}
	if host == "" && txtHint != "" && isSafeLabel(strings.ReplaceAll(txtHint, " ", "-")) {
		host = strings.ReplaceAll(txtHint, " ", "-")
	}
	return []Signal{{Kind: SignalMDNS, MAC: srcMAC, IP: ipSrc, Hostname: host, MDNSServices: svcList, SSDPServer: txtHint}}
}

// serviceName extracts "_airplay._tcp" from names such as
// "_airplay._tcp.local" or "Living Room._googlecast._tcp.local".
func serviceName(name string) (string, bool) {
	n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	n = strings.TrimSuffix(n, ".local")
	labels := strings.Split(n, ".")
	for i := 0; i+1 < len(labels); i++ {
		if strings.HasPrefix(labels[i], "_") && (labels[i+1] == "_tcp" || labels[i+1] == "_udp") {
			svc := labels[i] + "." + labels[i+1]
			if svc == "_services._dns-sd._udp" {
				return "", false
			}
			return svc, true
		}
	}
	return "", false
}

// localHostname returns the .local host label when name is a host record
// rather than a service record or reverse lookup.
func localHostname(name string) (string, bool) {
	n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if !strings.HasSuffix(n, ".local") {
		return "", false
	}
	if _, isSvc := serviceName(n); isSvc {
		return "", false
	}
	label := strings.TrimSuffix(n, ".local")
	if label == "" || strings.Contains(label, ".") || strings.HasPrefix(label, "_") || strings.Contains(label, "._") {
		return "", false
	}
	if !isSafeLabel(label) {
		return "", false
	}
	return label, true
}

func sanitizeHostname(s string) string {
	s = strings.TrimRight(s, "\x00")
	s = sanitizeText(s)
	if len(s) > 5 && strings.EqualFold(s[len(s)-6:], ".local") {
		s = s[:len(s)-6]
	}
	if !isSafeLabel(s) || len(s) > 63 {
		return ""
	}
	return s
}

func sanitizeText(s string) string {
	s = strings.TrimRight(s, "\x00")
	var b strings.Builder
	for _, r := range s {
		if r >= 32 && r < 127 {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

func isSafeLabel(s string) bool {
	if s == "" || len(s) > 63 {
		return false
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [8]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// buildDHCPPayload is shared by unit tests in this package.
func buildDHCPPayload(op byte, chaddr []byte, options []byte) []byte {
	b := make([]byte, 240)
	b[0] = op
	binary.BigEndian.PutUint16(b[10:12], 0x8000)
	copy(b[28:34], chaddr)
	copy(b[236:240], []byte{99, 130, 83, 99})
	return append(b, options...)
}
