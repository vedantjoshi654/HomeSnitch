// Package enrich adds GeoIP/ASN context to captured destinations and owns the
// plain-English wording used across alerts, device detail, and receipts.
package enrich

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang"
)

// UnresolvedASN is shown when no ASN database is installed or an IP is not
// covered by it. It matches storage's fallback marker.
const UnresolvedASN = "Unresolved (Add GeoLite2 .mmdb)"

// GeoStatus reports which optional databases were loaded.
type GeoStatus struct {
	CityDB   bool     `json:"city_db"`
	ASNDB    bool     `json:"asn_db"`
	CityPath string   `json:"city_path,omitempty"`
	ASNPath  string   `json:"asn_path,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

type geoResult struct {
	country string
	asnOrg  string
}

// Enricher looks up ISO country codes and ASN organizations using optional
// MaxMind GeoLite2/GeoIP2-compatible .mmdb files. It degrades gracefully:
// with no databases it reports LAN destinations and leaves public IPs
// unresolved instead of failing.
type Enricher struct {
	city *maxminddb.Reader
	asn  *maxminddb.Reader

	cityPath string
	asnPath  string
	warnings []string

	mu        sync.Mutex
	cache     map[string]geoResult
	ipDomains *IPDomainCache
}

var (
	cityCandidates = []string{"GeoLite2-City.mmdb", "GeoIP2-City.mmdb", "dbip-city-lite.mmdb"}
	asnCandidates  = []string{"GeoLite2-ASN.mmdb", "GeoIP2-ASN.mmdb", "GeoLite2-ISP.mmdb"}
)

// Open loads databases from <dataDir>/geoip. Missing or corrupt files never
// fail startup; they are recorded in Status().Warnings.
func Open(dataDir string) *Enricher {
	e := &Enricher{cache: map[string]geoResult{}, ipDomains: NewIPDomainCache(16384)}
	dir := filepath.Join(dataDir, "geoip")
	if r, path := openFirst(dir, cityCandidates); r != nil {
		e.city = r
		e.cityPath = path
	} else {
		e.warnings = append(e.warnings, "GeoLite2-City.mmdb not found in "+dir+" (country codes stay blank)")
	}
	if r, path := openFirst(dir, asnCandidates); r != nil {
		e.asn = r
		e.asnPath = path
	} else {
		e.warnings = append(e.warnings, "GeoLite2-ASN.mmdb not found in "+dir+" (ASN organizations show as unresolved)")
	}
	return e
}

func openFirst(dir string, names []string) (*maxminddb.Reader, string) {
	for _, name := range names {
		path := filepath.Join(dir, name)
		if _, err := os.Stat(path); err != nil {
			continue
		}
		r, err := maxminddb.Open(path)
		if err != nil {
			continue
		}
		return r, path
	}
	return nil, ""
}

// OpenPaths loads specific database files. Empty paths skip that database.
// It is primarily used by tests and custom deployments.
func OpenPaths(cityPath, asnPath string) (*Enricher, error) {
	e := &Enricher{cache: map[string]geoResult{}, ipDomains: NewIPDomainCache(16384)}
	if cityPath != "" {
		r, err := maxminddb.Open(cityPath)
		if err != nil {
			return nil, fmt.Errorf("open city db: %w", err)
		}
		e.city = r
		e.cityPath = cityPath
	}
	if asnPath != "" {
		r, err := maxminddb.Open(asnPath)
		if err != nil {
			e.Close()
			return nil, fmt.Errorf("open asn db: %w", err)
		}
		e.asn = r
		e.asnPath = asnPath
	}
	return e, nil
}

// Close releases database handles.
func (e *Enricher) Close() error {
	if e == nil {
		return nil
	}
	var firstErr error
	if e.city != nil {
		if err := e.city.Close(); err != nil {
			firstErr = err
		}
		e.city = nil
	}
	if e.asn != nil {
		if err := e.asn.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		e.asn = nil
	}
	return firstErr
}

// Status reports which databases were loaded.
func (e *Enricher) Status() GeoStatus {
	if e == nil {
		return GeoStatus{Warnings: []string{"enricher not initialized"}}
	}
	return GeoStatus{
		CityDB:   e.city != nil,
		ASNDB:    e.asn != nil,
		CityPath: e.cityPath,
		ASNPath:  e.asnPath,
		Warnings: append([]string(nil), e.warnings...),
	}
}

type cityRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
	RegisteredCountry struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"registered_country"`
}

type asnRecord struct {
	Number       uint   `maxminddb:"autonomous_system_number"`
	Organization string `maxminddb:"autonomous_system_organization"`
}

func isLANIP(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

// Lookup returns a country code (ISO 3166-1 alpha-2, "LAN" for local
// addresses, or "" when unknown) and an ASN organization. Public IPs that are
// absent from the databases return ("", "").
func (e *Enricher) Lookup(ipStr string) (country, asnOrg string) {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return "", ""
	}
	if isLANIP(ip) {
		return "LAN", "Local network"
	}
	if e == nil {
		return "", ""
	}
	key := ip.String()
	e.mu.Lock()
	if r, ok := e.cache[key]; ok {
		e.mu.Unlock()
		return r.country, r.asnOrg
	}
	e.mu.Unlock()

	res := e.lookupUncached(ip)
	e.mu.Lock()
	if len(e.cache) > 16384 {
		e.cache = map[string]geoResult{}
	}
	e.cache[key] = res
	e.mu.Unlock()
	return res.country, res.asnOrg
}

func (e *Enricher) lookupUncached(ip net.IP) geoResult {
	var res geoResult
	if e.city != nil {
		var rec cityRecord
		if err := e.city.Lookup(ip, &rec); err == nil {
			res.country = rec.Country.ISOCode
			if res.country == "" {
				res.country = rec.RegisteredCountry.ISOCode
			}
		}
	}
	if e.asn != nil {
		var rec asnRecord
		if err := e.asn.Lookup(ip, &rec); err == nil {
			res.asnOrg = rec.Organization
		}
	}
	return res
}

// LookupAt is a convenience wrapper used by tests and synthetic flows.
func (e *Enricher) LookupAt(ip net.IP, _ time.Time) (string, string) {
	if ip == nil {
		return "", ""
	}
	return e.Lookup(ip.String())
}

// RecordResolvedIP maps an observed external DNS answer IP back to its domain.
func (e *Enricher) RecordResolvedIP(ipStr, domain string, ttl time.Duration) {
	if e == nil || e.ipDomains == nil {
		return
	}
	e.ipDomains.Record(ipStr, domain, ttl, time.Now())
}

// LookupDomain returns the most recently resolved domain for an external IP.
func (e *Enricher) LookupDomain(ipStr string) string {
	if e == nil || e.ipDomains == nil {
		return ""
	}
	return e.ipDomains.Lookup(ipStr, time.Now())
}
