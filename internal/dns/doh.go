package dns

import "strings"

// dohHosts are well-known DNS-over-HTTPS / DNS-over-TLS endpoints. Resolving
// one of these names from a LAN device is a strong hint that the device is
// trying to reach an encrypted resolver and bypass HomeSnitch's DNS sinkhole.
// Detection is advisory: it raises an alert, it does not block the lookup.
var dohHosts = []string{
	"dns.google",
	"cloudflare-dns.com",
	"mozilla.cloudflare-dns.com",
	"dns.quad9.net",
	"doh.opendns.com",
	"dns.adguard.com",
	"dns.adguard-dns.com",
	"dns.nextdns.io",
	"doh.dns.sb",
	"doh.cleanbrowsing.org",
	"dns.cleanbrowsing.org",
	"doh.mullvad.net",
	"dns.mullvad.net",
	"doh.libredns.gr",
	"dns.libredns.gr",
	"doh.dns0.eu",
	"doh.pub",
	"doh.360.cn",
	"dns.alidns.com",
	"doh.aliyun.com",
	"doh.tiar.app",
	"dns.tiar.app",
	"doh.bortzmeyer.fr",
	"doh.centrale-france.fr",
	"doh.applied-privacy.net",
	"doh.cypherpunk.at",
	"doh.rubyfish.cn",
	"doh.dnspod.cn",
	"doh.comss.one",
	"doh.containerpi.com",
}

// DoHHosts returns a copy of the known encrypted-DNS endpoint hostnames.
func DoHHosts() []string {
	out := make([]string, len(dohHosts))
	copy(out, dohHosts)
	return out
}

// IsDoHHost reports whether domain is (or is a subdomain of) a known
// DNS-over-HTTPS / DNS-over-TLS endpoint hostname.
func IsDoHHost(domain string) bool {
	d := NormalizeDomain(domain)
	if d == "" {
		return false
	}
	for _, h := range dohHosts {
		if d == h || strings.HasSuffix(d, "."+h) {
			return true
		}
	}
	return false
}
