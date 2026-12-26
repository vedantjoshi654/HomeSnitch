package discovery

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/homesnitch/homesnitch/internal/model"
	"github.com/miekg/dns"
)

func ethFrame(dst, src net.HardwareAddr, etherType uint16, payload []byte) []byte {
	b := make([]byte, 14+len(payload))
	copy(b[0:6], dst)
	copy(b[6:12], src)
	binary.BigEndian.PutUint16(b[12:14], etherType)
	copy(b[14:], payload)
	return b
}

func arpPayload(op uint16, sha net.HardwareAddr, spa net.IP, tha net.HardwareAddr, tpa net.IP) []byte {
	b := make([]byte, 28)
	binary.BigEndian.PutUint16(b[0:2], 1)
	binary.BigEndian.PutUint16(b[2:4], 0x0800)
	b[4] = 6
	b[5] = 4
	binary.BigEndian.PutUint16(b[6:8], op)
	copy(b[8:14], sha)
	copy(b[14:18], spa.To4())
	copy(b[18:24], tha)
	copy(b[24:28], tpa.To4())
	return b
}

func udpFrame(srcMAC net.HardwareAddr, srcIP, dstIP string, sport, dport uint16, payload []byte) []byte {
	ip := &layers.IPv4{
		Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP,
		SrcIP: net.ParseIP(srcIP).To4(), DstIP: net.ParseIP(dstIP).To4(),
	}
	udp := &layers.UDP{SrcPort: layers.UDPPort(sport), DstPort: layers.UDPPort(dport)}
	_ = udp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, &layers.Ethernet{
		SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb}, EthernetType: layers.EthernetTypeIPv4,
	}, ip, udp, gopacket.Payload(payload)); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func TestParseARPSynthetic(t *testing.T) {
	mac := net.HardwareAddr{0x3c, 0x22, 0xfb, 0x01, 0x02, 0x03}
	frame := ethFrame(net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, mac, 0x0806,
		arpPayload(1, mac, net.IPv4(192, 168, 1, 50), net.HardwareAddr{0, 0, 0, 0, 0, 0}, net.IPv4(192, 168, 1, 1)))
	sigs := ParseFrame(frame)
	if len(sigs) != 1 {
		t.Fatalf("want 1 signal, got %d: %+v", len(sigs), sigs)
	}
	s := sigs[0]
	if s.Kind != SignalARP || s.MAC != "3c:22:fb:01:02:03" || s.IP != "192.168.1.50" {
		t.Fatalf("unexpected ARP signal: %+v", s)
	}
}

func TestParseDHCPOption55AndVendorClass(t *testing.T) {
	chaddr := []byte{0x3c, 0x22, 0xfb, 0xaa, 0xbb, 0xcc}
	opts := []byte{
		53, 1, 1, // message type discover
		12, 8, 'P', 'i', 'x', 'e', 'l', '-', '8', 0,
		55, 9, 1, 3, 6, 15, 26, 28, 51, 58, 59,
		60, 16, 'a', 'n', 'd', 'r', 'o', 'i', 'd', '-', 'd', 'h', 'c', 'p', '-', '1', '4', 0,
		255,
	}
	payload := buildDHCPPayload(1, chaddr, opts)
	info, ok := ParseDHCPPayload(payload)
	if !ok {
		t.Fatal("ParseDHCPPayload returned !ok")
	}
	if info.MAC != "3c:22:fb:aa:bb:cc" {
		t.Fatalf("mac = %q", info.MAC)
	}
	if info.Hostname != "Pixel-8" {
		t.Fatalf("hostname = %q", info.Hostname)
	}
	if info.Fingerprint != "1,3,6,15,26,28,51,58,59" {
		t.Fatalf("fingerprint = %q", info.Fingerprint)
	}
	if info.VendorClass != "android-dhcp-14" {
		t.Fatalf("vendor class = %q", info.VendorClass)
	}
	frame := udpFrame(chaddr, "0.0.0.0", "255.255.255.255", 68, 67, payload)
	sigs := ParseFrame(frame)
	if len(sigs) != 1 || sigs[0].Kind != SignalDHCP || sigs[0].Hostname != "Pixel-8" || sigs[0].DHCPFingerprint == "" {
		t.Fatalf("unexpected DHCP signals: %+v", sigs)
	}
}

func TestParseMDNSSynthetic(t *testing.T) {
	msg := new(dns.Msg)
	msg.Response = true
	msg.Answer = []dns.RR{
		&dns.PTR{Hdr: dns.RR_Header{Name: "_googlecast._tcp.local.", Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 120}, Ptr: "Living Room TV._googlecast._tcp.local."},
		&dns.SRV{Hdr: dns.RR_Header{Name: "Living Room TV._googlecast._tcp.local.", Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: 120}, Priority: 0, Weight: 0, Port: 8009, Target: "livingroom-tv.local."},
		&dns.A{Hdr: dns.RR_Header{Name: "livingroom-tv.local.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120}, A: net.IPv4(192, 168, 1, 80)},
	}
	payload, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	mac := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0x00, 0x11, 0x22}
	frame := udpFrame(mac, "192.168.1.80", "224.0.0.251", 5353, 5353, payload)
	sigs := ParseFrame(frame)
	if len(sigs) != 1 {
		t.Fatalf("want 1 signal, got %+v", sigs)
	}
	s := sigs[0]
	if s.Kind != SignalMDNS || s.MAC != "aa:bb:cc:00:11:22" || s.IP != "192.168.1.80" {
		t.Fatalf("unexpected mDNS signal: %+v", s)
	}
	if s.Hostname != "livingroom-tv" {
		t.Fatalf("hostname = %q", s.Hostname)
	}
	if len(s.MDNSServices) != 1 || s.MDNSServices[0] != "_googlecast._tcp" {
		t.Fatalf("services = %v", s.MDNSServices)
	}

	// TXT-only model/friendly-name extraction.
	msg2 := new(dns.Msg)
	msg2.Response = true
	msg2.Answer = []dns.RR{
		&dns.PTR{Hdr: dns.RR_Header{Name: "_googlecast._tcp.local.", Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 120}, Ptr: "Nest._googlecast._tcp.local."},
		&dns.TXT{Hdr: dns.RR_Header{Name: "Nest._googlecast._tcp.local.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 120}, Txt: []string{"md=Chromecast Ultra", "fn=Kitchen Display"}},
	}
	p2, _ := msg2.Pack()
	sigs2 := ParseFrame(udpFrame(mac, "192.168.1.81", "224.0.0.251", 5353, 5353, p2))
	if len(sigs2) != 1 || sigs2[0].Hostname != "Kitchen-Display" || sigs2[0].SSDPServer != "Kitchen Display" {
		t.Fatalf("mDNS TXT extraction = %+v", sigs2)
	}
}

func TestParseSSDPSynthetic(t *testing.T) {
	mac := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0x00, 0x11, 0x33}
	payload := []byte("NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nSERVER: Linux/5.10 UPnP/1.0 Roku/11.0\r\nNT: urn:schemas-upnp-org:device:MediaRenderer:1\r\nUSN: uuid:roku:ecp:1234\r\n\r\n")
	frame := udpFrame(mac, "192.168.1.90", "239.255.255.250", 1900, 1900, payload)
	sigs := ParseFrame(frame)
	if len(sigs) != 1 {
		t.Fatalf("want 1 signal, got %+v", sigs)
	}
	s := sigs[0]
	if s.Kind != SignalSSDP || !strings.Contains(s.SSDPServer, "Roku") || !strings.Contains(s.SSDPType, "MediaRenderer") {
		t.Fatalf("unexpected SSDP signal: %+v", s)
	}
}

func TestProcessFrameMergesAndClassifies(t *testing.T) {
	p := NewProcessor(nil)
	now := time.Unix(1_700_000_000, 0)
	mac := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0x00, 0x11, 0x44}

	arp := ethFrame(net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, mac, 0x0806,
		arpPayload(2, mac, net.IPv4(192, 168, 1, 70), net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, net.IPv4(192, 168, 1, 1)))
	obs, err := p.ProcessFrame(t.Context(), arp, now)
	if err != nil || len(obs) != 1 {
		t.Fatalf("arp: %v %+v", err, obs)
	}
	if obs[0].IP != "192.168.1.70" {
		t.Fatalf("ip = %q", obs[0].IP)
	}

	chaddr := []byte(mac)
	opts := []byte{12, 13, 'l', 'i', 'v', 'i', 'n', 'g', 'r', 'o', 'o', 'm', '-', 't', 'v', 55, 4, 1, 3, 6, 15, 255}
	dhcp := udpFrame(mac, "0.0.0.0", "255.255.255.255", 68, 67, buildDHCPPayload(1, chaddr, opts))
	if _, err := p.ProcessFrame(t.Context(), dhcp, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}

	msg := new(dns.Msg)
	msg.Response = true
	msg.Answer = []dns.RR{&dns.PTR{Hdr: dns.RR_Header{Name: "_googlecast._tcp.local.", Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 120}, Ptr: "Living Room TV._googlecast._tcp.local."}}
	mdnsPayload, _ := msg.Pack()
	mdns := udpFrame(mac, "192.168.1.70", "224.0.0.251", 5353, 5353, mdnsPayload)
	obs, err = p.ProcessFrame(t.Context(), mdns, now.Add(2*time.Second))
	if err != nil || len(obs) != 1 {
		t.Fatalf("mdns: %v %+v", err, obs)
	}
	got := obs[0]
	if got.IP != "192.168.1.70" || got.Hostname != "livingroom-tv" || got.DHCPFingerprint != "1,3,6,15" {
		t.Fatalf("merged identity lost: %+v", got)
	}
	if got.PolicyClass != model.ClassB || got.DeviceType != "Streaming Device" {
		t.Fatalf("class/type = %s/%s (%s)", got.PolicyClass, got.DeviceType, got.ClassReason)
	}
	if len(got.MDNSServices) != 1 || got.MDNSServices[0] != "_googlecast._tcp" {
		t.Fatalf("services = %v", got.MDNSServices)
	}
}

func TestClassifierDeterministic(t *testing.T) {
	cases := []struct {
		name string
		obs  model.DiscoveryObservation
		want model.PolicyClass
		typ  string
	}{
		{"iphone", model.DiscoveryObservation{Vendor: "Apple, Inc.", DHCPVendorClass: "iPhone", Hostname: "iPhone-von"}, model.ClassA, "Phone"},
		{"android", model.DiscoveryObservation{Vendor: "Unknown", DHCPVendorClass: "android-dhcp-14", Hostname: "Pixel-8"}, model.ClassA, "Phone"},
		{"windows", model.DiscoveryObservation{Vendor: "Dell Inc.", DHCPVendorClass: "MSFT 5.0", Hostname: "DESKTOP-ABC123"}, model.ClassA, "Desktop"},
		{"chromecast", model.DiscoveryObservation{Vendor: "Google, Inc.", MDNSServices: []string{"_googlecast._tcp"}, Hostname: "Living Room TV"}, model.ClassB, "Streaming Device"},
		{"playstation", model.DiscoveryObservation{Vendor: "Sony Interactive Entertainment", Hostname: "PS5-123"}, model.ClassB, "Game Console"},
		{"rtsp-camera", model.DiscoveryObservation{Vendor: "Hikvision", MDNSServices: []string{"_rtsp._tcp"}, Hostname: "front-door"}, model.ClassC, "Camera"},
		{"espressif", model.DiscoveryObservation{Vendor: "Espressif Inc.", Hostname: "esp32-abc"}, model.ClassC, "IoT Device"},
		{"printer", model.DiscoveryObservation{Vendor: "Brother Industries", MDNSServices: []string{"_ipp._tcp"}, Hostname: "brother-printer"}, model.ClassC, "Printer"},
		{"unknown", model.DiscoveryObservation{Vendor: "Unknown", Hostname: "mystery-box"}, model.ClassD, "Unknown"},
		{"hp-laptop-not-printer", model.DiscoveryObservation{Vendor: "HP Inc.", DHCPVendorClass: "MSFT 5.0", Hostname: "DESKTOP-HP1"}, model.ClassA, "Desktop"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Classify(tc.obs)
			if got.Class != tc.want {
				t.Fatalf("class = %s, want %s (%s)", got.Class, tc.want, got.Reason)
			}
			if got.DeviceType != tc.typ {
				t.Fatalf("type = %q, want %q", got.DeviceType, tc.typ)
			}
		})
	}
}

func TestSuggestMergeRandomizedMAC(t *testing.T) {
	now := int64(1_800_000_000)
	existing := []model.Device{
		{ID: "dev-1", PrimaryMAC: "3c:22:fb:11:22:33", DHCPFingerprint: "1,3,6,15,26,28,51,58,59", Hostname: "Pixel-8", LastSeen: now - 86400,
			MDNSServices: []string{"_googlecast._tcp", "_airplay._tcp"}},
		{ID: "dev-old", PrimaryMAC: "3c:22:fb:99:99:99", DHCPFingerprint: "1,3,6,15,26,28,51,58,59", Hostname: "Pixel-8", LastSeen: now - 8*86400},
	}
	randObs := model.DiscoveryObservation{
		MAC: "02:aa:bb:cc:dd:ee", DHCPFingerprint: "1,3,6,15,26,28,51,58,59", Hostname: "pixel-8",
	}
	if !IsLocallyAdministered(randObs.MAC) {
		t.Fatal("test MAC must be locally administered")
	}
	got := SuggestMerge(randObs, existing, now)
	if got == nil || got.PrimaryID != "dev-1" || got.Score < 0.8 || got.Reason == "" {
		t.Fatalf("unexpected suggestion: %+v", got)
	}
	// A globally administered MAC must never be suggested.
	randObs.MAC = "3c:22:fb:aa:bb:cc"
	if got := SuggestMerge(randObs, existing, now); got != nil {
		t.Fatalf("global MAC suggested: %+v", got)
	}
	// Different fingerprint must not match, even with the same hostname.
	randObs.MAC = "02:aa:bb:cc:dd:ef"
	randObs.DHCPFingerprint = "1,3,6"
	if got := SuggestMerge(randObs, existing, now); got != nil {
		t.Fatalf("mismatched fingerprint suggested: %+v", got)
	}
}

func TestOUILookupAndRandomized(t *testing.T) {
	if n := OUIEntryCount(); n < 30000 {
		t.Fatalf("OUI table too small: %d", n)
	}
	if v := LookupVendor("b8:27:eb:12:34:56"); !strings.Contains(v, "Raspberry") {
		t.Fatalf("Raspberry Pi OUI lookup = %q", v)
	}
	if v := LookupVendor("02:11:22:33:44:55"); v != "Unknown" {
		t.Fatalf("locally administered MAC vendor = %q", v)
	}
}
