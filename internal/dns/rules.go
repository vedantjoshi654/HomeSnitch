package dns

import (
	"strings"
	"time"
)

// Source describes a downloadable domain blocklist.
type Source struct {
	Name     string `json:"name"`
	URL      string `json:"url,omitempty"`
	Category string `json:"category"`
	Format   string `json:"format"` // "hosts" or "domains"
}

// Blocklist formats understood by parseRules.
const (
	FormatHosts   = "hosts"
	FormatDomains = "domains"
)

// DefaultSources returns the production blocklist sources fetched by the
// daemon. OISD and StevenBlack are free, community-maintained lists.
func DefaultSources() []Source {
	return []Source{
		{
			Name:     "stevenblack-unified",
			URL:      "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
			Category: "ads",
			Format:   FormatHosts,
		},
		{
			Name:     "oisd-big",
			URL:      "https://big.oisd.nl/domainswild",
			Category: "tracking",
			Format:   FormatDomains,
		},
	}
}

// builtinTelemetry is a small seed list of well-known analytics/telemetry
// endpoints. It is always active, even when downloads are disabled or fail,
// so the "telemetry" category and offline installs have real protection.
var builtinTelemetry = []string{
	"app-measurement.com",
	"google-analytics.com",
	"analytics.google.com",
	"googletagmanager.com",
	"firebaselogging.googleapis.com",
	"crashlytics.com",
	"appsflyer.com",
	"adjust.com",
	"branch.io",
	"mixpanel.com",
	"segment.io",
	"amplitude.com",
	"heap.io",
	"fullstory.com",
	"hotjar.com",
	"newrelic.com",
	"bugsnag.com",
	"sentry.io",
	"datadoghq.com",
	"applovin.com",
	"vungle.com",
	"inmobi.com",
	"unityads.unity3d.com",
	"scorecardresearch.com",
	"quantserve.com",
	"adnxs.com",
}

// BuiltinTelemetryRules returns a copy of the built-in telemetry domains.
func BuiltinTelemetryRules() []string {
	out := make([]string, len(builtinTelemetry))
	copy(out, builtinTelemetry)
	return out
}

type ruleNode struct {
	children map[string]*ruleNode
	category string
}

// RuleSet is an immutable suffix trie loaded once and published atomically.
// A rule for "example.com" matches example.com and all of its subdomains; the
// most specific matching rule wins.
type RuleSet struct {
	root       *ruleNode
	count      int
	categories map[string]int
	loadedAt   time.Time
}

type ruleBuilder struct {
	root       *ruleNode
	count      int
	categories map[string]int
}

func newRuleBuilder() *ruleBuilder {
	return &ruleBuilder{root: &ruleNode{children: map[string]*ruleNode{}}, categories: map[string]int{}}
}

func (b *ruleBuilder) add(domain, category string) bool {
	d := NormalizeDomain(domain)
	if !validDomain(d) || category == "" {
		return false
	}
	labels := strings.Split(d, ".")
	node := b.root
	for i := len(labels) - 1; i >= 0; i-- {
		label := labels[i]
		child := node.children[label]
		if child == nil {
			child = &ruleNode{children: map[string]*ruleNode{}}
			node.children[label] = child
		}
		node = child
	}
	if node.category != "" {
		// Keep the first category assigned (built-in telemetry and earlier
		// sources win over later duplicates).
		return false
	}
	node.category = category
	b.count++
	b.categories[category]++
	return true
}

func (b *ruleBuilder) build() *RuleSet {
	cats := make(map[string]int, len(b.categories))
	for k, v := range b.categories {
		cats[k] = v
	}
	return &RuleSet{root: b.root, count: b.count, categories: cats, loadedAt: time.Now()}
}

// NormalizeDomain lowercases a query name and strips trailing dots and common
// wildcard/adblock prefixes.
func NormalizeDomain(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.Trim(s, " \t\r\n")
	if i := strings.IndexByte(s, '#'); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "||")
	s = strings.TrimPrefix(s, "|")
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, ".")
	s = strings.TrimSuffix(s, "^")
	if i := strings.IndexByte(s, '$'); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimRight(s, ".")
	return s
}

// validDomain accepts lower-case DNS names with at least two labels. It is
// deliberately strict so a malformed blocklist line cannot create absurd trie
// entries.
func validDomain(d string) bool {
	if len(d) == 0 || len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	labels := strings.Split(d, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
				continue
			}
			return false
		}
	}
	// Reject bare IPv4 literals such as 0.0.0.0 or 192.168.1.1.
	if isNumericLabels(labels) {
		return false
	}
	return true
}

func isNumericLabels(labels []string) bool {
	for _, l := range labels {
		if l == "" {
			return false
		}
		for i := 0; i < len(l); i++ {
			if l[i] < '0' || l[i] > '9' {
				return false
			}
		}
	}
	return true
}

func isIPToken(tok string) bool {
	if tok == "" {
		return false
	}
	hasSep := false
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		switch {
		case c >= '0' && c <= '9':
		case c >= 'a' && c <= 'f', c >= 'A' && c <= 'F', c == ':', c == '.':
			hasSep = true
		default:
			return false
		}
	}
	return hasSep
}

var skipDomains = map[string]bool{
	"localhost":              true,
	"localhost.localdomain":  true,
	"local":                  true,
	"broadcasthost":          true,
	"ip6-localhost":          true,
	"ip6-loopback":           true,
	"ip6-localnet":           true,
	"ip6-mcastprefix":        true,
	"ip6-allnodes":           true,
	"ip6-allrouters":         true,
	"ip6-allhosts":           true,
	"0.0.0.0":                true,
	"127.0.0.1":              true,
	"255.255.255.255":        true,
	"localdomain":            true,
	"localhost6":             true,
	"localhost4":             true,
	"localhost.localdomain6": true,
}

// parseRules parses either a hosts file or a plain/wildcard/adblock domain
// list into the builder.
func parseRules(data []byte, format, category string, b *ruleBuilder) (added int) {
	if format == "" {
		format = FormatDomains
	}
	text := string(data)
	lines := strings.Split(text, "\n")
	for _, raw := range lines {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") || strings.HasPrefix(line, "[") {
			continue
		}
		if i := strings.Index(line, "#"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" || strings.HasPrefix(line, "@@") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		candidates := fields
		if (format == FormatHosts || format == FormatDomains) && isIPToken(fields[0]) && len(fields) > 1 {
			candidates = fields[1:]
		} else if isIPToken(fields[0]) && len(fields) == 1 {
			continue
		}
		for _, tok := range candidates {
			d := NormalizeDomain(tok)
			if skipDomains[d] {
				continue
			}
			if b.add(d, category) {
				added++
			}
		}
	}
	return added
}

// Match returns the category of the most specific matching rule for the
// domain (including parent-domain rules).
func (rs *RuleSet) Match(domain string) (string, bool) {
	if rs == nil || rs.root == nil {
		return "", false
	}
	d := NormalizeDomain(domain)
	if d == "" || !strings.Contains(d, ".") {
		return "", false
	}
	labels := strings.Split(d, ".")
	node := rs.root
	matched := ""
	for i := len(labels) - 1; i >= 0; i-- {
		child := node.children[labels[i]]
		if child == nil {
			break
		}
		node = child
		if node.category != "" {
			matched = node.category
		}
	}
	if matched == "" {
		return "", false
	}
	return matched, true
}

// Count returns the number of rules in the set.
func (rs *RuleSet) Count() int {
	if rs == nil {
		return 0
	}
	return rs.count
}

// Categories returns a copy of the per-category rule counts.
func (rs *RuleSet) Categories() map[string]int {
	out := map[string]int{}
	if rs == nil {
		return out
	}
	for k, v := range rs.categories {
		out[k] = v
	}
	return out
}

// LoadedAt reports when the rule set was built.
func (rs *RuleSet) LoadedAt() time.Time {
	if rs == nil {
		return time.Time{}
	}
	return rs.loadedAt
}

// EmptyRuleSet returns a RuleSet containing only the built-in telemetry seeds.
func EmptyRuleSet() *RuleSet {
	b := newRuleBuilder()
	for _, d := range builtinTelemetry {
		b.add(d, "telemetry")
	}
	return b.build()
}
