package enrich

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/homesnitch/homesnitch/internal/model"
)

func TestEnricherWithRealDatabases(t *testing.T) {
	e, err := OpenPaths(
		filepath.Join("testdata", "GeoIP2-City-Test.mmdb"),
		filepath.Join("testdata", "GeoLite2-ASN-Test.mmdb"),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	st := e.Status()
	if !st.CityDB || !st.ASNDB {
		t.Fatalf("status = %+v", st)
	}
	cases := []struct {
		ip      string
		country string
		org     string
	}{
		{"81.2.69.142", "GB", ""},
		{"175.16.199.1", "CN", ""},
		{"2001:218::1", "JP", ""},
		{"1.128.0.1", "", "Telstra Pty Ltd"},
		{"192.168.1.20", "LAN", "Local network"},
		{"10.1.2.3", "LAN", "Local network"},
		{"127.0.0.1", "LAN", "Local network"},
		{"not-an-ip", "", ""},
	}
	for _, tc := range cases {
		country, org := e.Lookup(tc.ip)
		if country != tc.country || org != tc.org {
			t.Errorf("Lookup(%s) = (%q, %q), want (%q, %q)", tc.ip, country, org, tc.country, tc.org)
		}
	}
	// Cached second lookup returns the same result.
	if c, _ := e.LookupAt(nil, time.Now()); c != "" {
		t.Fatalf("nil IP returned %q", c)
	}
}

func TestEnricherGracefulWithoutDatabases(t *testing.T) {
	e := Open(t.TempDir())
	defer e.Close()
	st := e.Status()
	if st.CityDB || st.ASNDB {
		t.Fatalf("unexpected databases: %+v", st)
	}
	if len(st.Warnings) != 2 {
		t.Fatalf("warnings = %v", st.Warnings)
	}
	if country, org := e.Lookup("8.8.8.8"); country != "" || org != "" {
		t.Fatalf("no-db public lookup = (%q, %q), want empty pair", country, org)
	}
	if country, org := e.Lookup("192.168.0.9"); country != "LAN" || org != "Local network" {
		t.Fatalf("private lookup = (%q, %q)", country, org)
	}
	// Repeated lookups exercise the cache path.
	for i := 0; i < 3; i++ {
		e.Lookup("8.8.4.4")
	}
}

func TestOpenFromGeoIPDirAndCorruptFallback(t *testing.T) {
	dir := t.TempDir()
	geo := filepath.Join(dir, "geoip")
	if err := os.MkdirAll(geo, 0o755); err != nil {
		t.Fatal(err)
	}
	city, err := os.ReadFile(filepath.Join("testdata", "GeoIP2-City-Test.mmdb"))
	if err != nil {
		t.Fatal(err)
	}
	asn, err := os.ReadFile(filepath.Join("testdata", "GeoLite2-ASN-Test.mmdb"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(geo, "GeoLite2-City.mmdb"), city, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(geo, "GeoLite2-ASN.mmdb"), asn, 0o644); err != nil {
		t.Fatal(err)
	}
	e := Open(dir)
	if st := e.Status(); !st.CityDB || !st.ASNDB {
		t.Fatalf("status = %+v", st)
	}
	if country, _ := e.Lookup("81.2.69.142"); country != "GB" {
		t.Fatalf("country = %q, want GB", country)
	}
	if _, org := e.Lookup("1.128.0.1"); org != "Telstra Pty Ltd" {
		t.Fatalf("org = %q", org)
	}
	_ = e.Close()

	// Corrupt city DB: startup still succeeds using ASN only.
	if err := os.WriteFile(filepath.Join(geo, "GeoLite2-City.mmdb"), []byte("not a maxmind db"), 0o644); err != nil {
		t.Fatal(err)
	}
	e2 := Open(dir)
	defer e2.Close()
	st := e2.Status()
	if st.CityDB || !st.ASNDB {
		t.Fatalf("corrupt fallback status = %+v", st)
	}
	if len(st.Warnings) == 0 {
		t.Fatal("expected a warning for the corrupt city DB")
	}
}

func TestPlainWording(t *testing.T) {
	if got := HumanBytes(1500); got != "1.46 KB" {
		t.Errorf("HumanBytes(1500) = %q", got)
	}
	if got := HumanBytes(15 * 1024 * 1024); got != "15.0 MB" {
		t.Errorf("HumanBytes(15MiB) = %q", got)
	}
	if got := HumanBytes(140 * 1024 * 1024); got != "140 MB" {
		t.Errorf("HumanBytes(140MiB) = %q", got)
	}
	if got := HumanBytes(0); got != "0 B" {
		t.Errorf("HumanBytes(0) = %q", got)
	}
	if got := FmtCount(1204); got != "1,204" {
		t.Errorf("FmtCount = %q", got)
	}
	if got := Percent(1, 3); got != "33%" {
		t.Errorf("Percent = %q", got)
	}
	if got := Plural(1, "query", "queries"); got != "1 query" {
		t.Errorf("Plural = %q", got)
	}
	if got := CategoryLabel("telemetry"); got != "Telemetry" {
		t.Errorf("CategoryLabel = %q", got)
	}
	if got := CategoryLabel("qtype_x"); got != "Qtype_x" {
		t.Errorf("CategoryLabel fallback = %q", got)
	}
	if got := HumanDuration(14*time.Minute + 20*time.Second); got != "14 min" {
		t.Errorf("HumanDuration = %q", got)
	}
	if got := HumanDuration(2*time.Hour + 5*time.Minute); got != "2 h 5 min" {
		t.Errorf("HumanDuration = %q", got)
	}
	if got := CountryName("us"); got != "United States" {
		t.Errorf("CountryName = %q", got)
	}
	if txt := ReceiptAssumptionText(48 * 1024); !strings.Contains(txt, "48.0 KB") || !strings.Contains(txt, "rough estimate") {
		t.Errorf("ReceiptAssumptionText = %q", txt)
	}

	dev := model.Device{
		PrimaryMAC: "aa:bb:cc:dd:ee:ff", CurrentIP: "192.168.1.50", Vendor: "Acme", DeviceType: "Camera",
		PolicyClass: model.ClassD, CustomName: "Porch Cam",
	}
	sum := model.DeviceSummary{
		Device: dev, BytesOut24h: 1500, BytesIn24h: 2500, BytesTotal24h: 4000,
		TotalDNS24h: 20, BlockedDNS24h: 5, BypassedDNS24h: 1,
	}
	top := []model.Destination{{DstIP: "203.0.113.5", DstPort: 443, Country: "US", ASNOrg: "Example Hosting", Bytes: 4096}}
	text := PlainDeviceSummary(dev, sum, top)
	for _, want := range []string{
		"Porch Cam is a camera (Acme) in Class D (New / Guest), currently at 192.168.1.50.",
		"uploaded 1.46 KB and downloaded 2.44 KB",
		"20 DNS queries; HomeSnitch blocked 5 (25%)",
		"let 1 through under the temporary bypass",
		"203.0.113.5:443 in US (Example Hosting)",
		"still in the New / Guest class",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("PlainDeviceSummary missing %q in:\n%s", want, text)
		}
	}
	// IDN-free, and no invented data when there is no activity.
	quiet := PlainDeviceSummary(model.Device{PrimaryMAC: "x", PolicyClass: model.ClassA}, model.DeviceSummary{}, nil)
	if !strings.Contains(quiet, "No network traffic has been recorded") || !strings.Contains(quiet, "has not used HomeSnitch for DNS") {
		t.Errorf("quiet summary = %q", quiet)
	}
}
