package dns

import (
	"sort"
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
	"doubleclick.net",
}

// BuiltinTelemetryRules returns a copy of the built-in telemetry domains.
func BuiltinTelemetryRules() []string {
	out := make([]string, len(builtinTelemetry))
	copy(out, builtinTelemetry)
	return out
}

// flatNode and flatEdge store the compiled suffix trie in pointer-free CSR
// arrays backed by a single deduplicated label arena string. This keeps
// 280k+ domains well under 20 MB RAM and avoids GC pointer scans on lookups.
type flatNode struct {
	edgeStart uint32
	edgeCount uint32
	catID     uint8
}

type flatEdge struct {
	labelOff uint32
	labelLen uint16
	child    uint32
}

// RuleSet is an immutable compact suffix trie published atomically.
// A rule for "example.com" matches example.com and all of its subdomains; the
// most specific matching rule wins.
type RuleSet struct {
	nodes      []flatNode
	edges      []flatEdge
	arena      string
	catNames   []string
	count      int
	categories map[string]int
	loadedAt   time.Time
}

type buildNode struct {
	children map[string]*buildNode
	catID    uint8
}

type ruleBuilder struct {
	root       *buildNode
	count      int
	categories map[string]int
	catIndex   map[string]uint8
	catNames   []string
}

func newRuleBuilder() *ruleBuilder {
	return &ruleBuilder{
		root:       &buildNode{children: map[string]*buildNode{}},
		categories: map[string]int{},
		catIndex:   map[string]uint8{},
		catNames:   []string{""},
	}
}

func (b *ruleBuilder) internCat(cat string) uint8 {
	if id, ok := b.catIndex[cat]; ok {
		return id
	}
	id := uint8(len(b.catNames))
	b.catIndex[cat] = id
	b.catNames = append(b.catNames, cat)
	return id
}

func (b *ruleBuilder) add(domain, category string) bool {
	d := NormalizeDomain(domain)
	if !validDomain(d) || category == "" {
		return false
	}
	node := b.root
	end := len(d)
	for end > 0 {
		dot := strings.LastIndexByte(d[:end], '.')
		label := d[dot+1 : end]
		child := node.children[label]
		if child == nil {
			child = &buildNode{children: map[string]*buildNode{}}
			node.children[label] = child
		}
		node = child
		if dot < 0 {
			break
		}
		end = dot
	}
	if node.catID != 0 {
		// Keep the first category assigned (built-in telemetry and earlier
		// sources win over later duplicates).
		return false
	}
	node.catID = b.internCat(category)
	b.count++
	b.categories[category]++
	return true
}

type labelSpan struct {
	off uint32
	len uint16
}

func (b *ruleBuilder) build() *RuleSet {
	cats := make(map[string]int, len(b.categories))
	for k, v := range b.categories {
		cats[k] = v
	}

	var (
		nodes []flatNode
		edges []flatEdge
		arena strings.Builder
		intern = map[string]labelSpan{}
	)
	internLabel := func(s string) labelSpan {
		if sp, ok := intern[s]; ok {
			return sp
		}
		off := uint32(arena.Len())
		arena.WriteString(s)
		sp := labelSpan{off: off, len: uint16(len(s))}
		intern[s] = sp
		return sp
	}

	// Flatten BFS so all edges for a node are contiguous in `edges` and
	// child indices are allocated in breadth-first order for cache locality.
	type queueItem struct {
		src *buildNode
		idx uint32
	}
	nodes = append(nodes, flatNode{catID: b.root.catID})
	queue := []queueItem{{src: b.root, idx: 0}}
	for head := 0; head < len(queue); head++ {
		item := queue[head]
		n := item.src
		if len(n.children) == 0 {
			continue
		}
		keys := make([]string, 0, len(n.children))
		for k := range n.children {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		start := uint32(len(edges))
		nodes[item.idx].edgeStart = start
		nodes[item.idx].edgeCount = uint32(len(keys))
		for _, k := range keys {
			childNode := n.children[k]
			childIdx := uint32(len(nodes))
			nodes = append(nodes, flatNode{catID: childNode.catID})
			sp := internLabel(k)
			edges = append(edges, flatEdge{
				labelOff: sp.off,
				labelLen: sp.len,
				child:    childIdx,
			})
			queue = append(queue, queueItem{src: childNode, idx: childIdx})
		}
	}

	return &RuleSet{
		nodes:      nodes,
		edges:      edges,
		arena:      arena.String(),
		catNames:   append([]string(nil), b.catNames...),
		count:      b.count,
		categories: cats,
		loadedAt:   time.Now(),
	}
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

func isCanonicalLowerDomain(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	hasDot := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		if c == '.' {
			if i == 0 || i == len(s)-1 || s[i-1] == '.' {
				return false
			}
			hasDot = true
			continue
		}
		return false
	}
	return hasDot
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

func (rs *RuleSet) edgeLabel(e flatEdge) string {
	return rs.arena[e.labelOff : e.labelOff+uint32(e.labelLen)]
}

func (rs *RuleSet) findChild(nodeIdx uint32, label string) (uint32, bool) {
	n := rs.nodes[nodeIdx]
	if n.edgeCount == 0 {
		return 0, false
	}
	slice := rs.edges[n.edgeStart : n.edgeStart+n.edgeCount]
	if len(slice) <= 8 {
		for _, e := range slice {
			if rs.edgeLabel(e) == label {
				return e.child, true
			}
		}
		return 0, false
	}
	lo, hi := 0, len(slice)-1
	for lo <= hi {
		mid := int(uint(lo+hi) >> 1)
		lbl := rs.edgeLabel(slice[mid])
		if lbl == label {
			return slice[mid].child, true
		}
		if lbl < label {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return 0, false
}

// Match returns the category of the most specific matching rule for the
// domain (including parent-domain rules). Hot-path lookups allocate 0 bytes.
func (rs *RuleSet) Match(domain string) (string, bool) {
	if rs == nil || len(rs.nodes) == 0 {
		return "", false
	}
	d := domain
	if !isCanonicalLowerDomain(d) {
		d = NormalizeDomain(d)
		if d == "" || !strings.Contains(d, ".") {
			return "", false
		}
	}
	cur := uint32(0)
	var matched uint8
	end := len(d)
	for end > 0 {
		dot := strings.LastIndexByte(d[:end], '.')
		label := d[dot+1 : end]
		child, ok := rs.findChild(cur, label)
		if !ok {
			break
		}
		cur = child
		if cid := rs.nodes[cur].catID; cid != 0 {
			matched = cid
		}
		if dot < 0 {
			break
		}
		end = dot
	}
	if matched == 0 || int(matched) >= len(rs.catNames) {
		return "", false
	}
	return rs.catNames[matched], true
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

// RuleMatch is one domain returned by RuleSet.Search.
type RuleMatch struct {
	Domain   string `json:"domain"`
	Category string `json:"category"`
}

// Search returns up to limit rules whose domain contains query (case
// insensitive). It walks the flat trie in sorted order for the admin UI.
func (rs *RuleSet) Search(query string, limit int) []RuleMatch {
	if rs == nil || len(rs.nodes) == 0 {
		return []RuleMatch{}
	}
	q := strings.ToLower(strings.TrimSpace(query))
	if len(q) < 2 {
		return []RuleMatch{}
	}
	if limit <= 0 {
		limit = 25
	}
	if limit > 200 {
		limit = 200
	}
	out := []RuleMatch{}
	var walk func(nodeIdx uint32, rev []string)
	walk = func(nodeIdx uint32, rev []string) {
		if len(out) >= limit {
			return
		}
		n := rs.nodes[nodeIdx]
		if n.catID != 0 {
			labels := make([]string, len(rev))
			for i := range rev {
				labels[i] = rev[len(rev)-1-i]
			}
			d := strings.Join(labels, ".")
			if strings.Contains(d, q) {
				out = append(out, RuleMatch{Domain: d, Category: rs.catNames[n.catID]})
				if len(out) >= limit {
					return
				}
			}
		}
		if n.edgeCount == 0 {
			return
		}
		for _, e := range rs.edges[n.edgeStart : n.edgeStart+n.edgeCount] {
			walk(e.child, append(rev, rs.edgeLabel(e)))
			if len(out) >= limit {
				return
			}
		}
	}
	walk(0, []string{})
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
