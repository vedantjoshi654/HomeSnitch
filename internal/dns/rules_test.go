package dns

import "testing"

func TestParseHostsAndWildcardDomains(t *testing.T) {
	b := newRuleBuilder()
	hosts := `# comment line
127.0.0.1 localhost
0.0.0.0 ads.example.com
0.0.0.0 tracker.example.net extra.example.org # trailing
::1 ip6-localhost
0.0.0.0 0.0.0.0
`
	added := parseRules([]byte(hosts), FormatHosts, "ads", b)
	if added != 3 {
		t.Fatalf("hosts added = %d, want 3", added)
	}
	domains := `# wildcard list
*.wild.example
||adblock.example^
plain.example.com
@@||exception.example^
! comment
bad domain with spaces
notadomain
`
	if n := parseRules([]byte(domains), FormatDomains, "tracking", b); n != 3 {
		t.Fatalf("domains added = %d, want 3", n)
	}
	rs := b.build()
	cases := []struct {
		domain string
		want   string
		ok     bool
	}{
		{"ads.example.com", "ads", true},
		{"deep.sub.ads.example.com.", "ads", true},
		{"example.com", "", false},
		{"tracker.example.net", "ads", true},
		{"extra.example.org", "ads", true},
		{"wild.example", "tracking", true},
		{"a.b.wild.example", "tracking", true},
		{"notwild.example", "", false},
		{"adblock.example", "tracking", true},
		{"x.adblock.example", "tracking", true},
		{"plain.example.com", "tracking", true},
		{"exception.example", "", false},
		{"localhost", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		got, ok := rs.Match(tc.domain)
		if got != tc.want || ok != tc.ok {
			t.Errorf("Match(%q) = (%q, %v), want (%q, %v)", tc.domain, got, ok, tc.want, tc.ok)
		}
	}
	if rs.Count() != 6 {
		t.Errorf("Count = %d, want 6", rs.Count())
	}
	if rs.Categories()["ads"] != 3 || rs.Categories()["tracking"] != 3 {
		t.Errorf("categories = %v", rs.Categories())
	}
}

func TestMostSpecificRuleWins(t *testing.T) {
	b := newRuleBuilder()
	b.add("example.com", "ads")
	b.add("telemetry.example.com", "telemetry")
	rs := b.build()
	if cat, ok := rs.Match("telemetry.example.com"); !ok || cat != "telemetry" {
		t.Fatalf("subdomain = %q %v, want telemetry", cat, ok)
	}
	if cat, ok := rs.Match("www.telemetry.example.com"); !ok || cat != "telemetry" {
		t.Fatalf("nested = %q %v, want telemetry", cat, ok)
	}
	if cat, ok := rs.Match("shop.example.com"); !ok || cat != "ads" {
		t.Fatalf("parent rule = %q %v, want ads", cat, ok)
	}
	// Duplicate later rule must not overwrite the earlier category.
	if b.add("telemetry.example.com", "tracking") {
		t.Fatal("duplicate rule reported as added")
	}
}

func TestBuiltinTelemetryRules(t *testing.T) {
	rs := EmptyRuleSet()
	if rs.Count() != len(BuiltinTelemetryRules()) {
		t.Fatalf("builtin count = %d, want %d", rs.Count(), len(BuiltinTelemetryRules()))
	}
	for _, d := range []string{"www.google-analytics.com", "app-measurement.com", "api.segment.io", "app.appsflyer.com"} {
		if cat, ok := rs.Match(d); !ok || cat != "telemetry" {
			t.Errorf("Match(%q) = %q %v, want telemetry", d, cat, ok)
		}
	}
	if _, ok := rs.Match("example.com"); ok {
		t.Error("example.com should not be blocked by builtins")
	}
}

func TestNormalizeDomain(t *testing.T) {
	cases := map[string]string{
		"  WWW.Example.COM. ": "www.example.com",
		"||Foo.Bar^":          "foo.bar",
		"*.tracker.example":   "tracker.example",
		"a.b$third-party":     "a.b",
		".":                   "",
	}
	for in, want := range cases {
		if got := NormalizeDomain(in); got != want {
			t.Errorf("NormalizeDomain(%q) = %q, want %q", in, got, want)
		}
	}
}
