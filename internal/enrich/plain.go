package enrich

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/homesnitch/homesnitch/internal/model"
)

// CategoryLabel returns the plain-English label for a DNS category.
func CategoryLabel(cat string) string {
	switch strings.ToLower(strings.TrimSpace(cat)) {
	case "ads":
		return "Ads"
	case "tracking":
		return "Trackers"
	case "telemetry":
		return "Telemetry"
	case "malware":
		return "Malware"
	case "adult":
		return "Adult content"
	case "quarantine":
		return "Quarantine"
	case "manual":
		return "Manual block"
	case "override":
		return "Allow rule"
	case "clean", "":
		return "Clean"
	default:
		return strings.ToUpper(cat[:1]) + cat[1:]
	}
}

// HumanBytes formats a byte count using binary units.
func HumanBytes(n int64) string {
	if n < 0 {
		return "-" + HumanBytes(-n)
	}
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	units := []string{"KB", "MB", "GB", "TB", "PB"}
	v := float64(n)
	i := -1
	for v >= unit && i < len(units)-1 {
		v /= unit
		i++
	}
	if v >= 100 {
		return fmt.Sprintf("%.0f %s", v, units[i])
	}
	if v >= 10 {
		return fmt.Sprintf("%.1f %s", v, units[i])
	}
	return fmt.Sprintf("%.2f %s", v, units[i])
}

// FmtCount formats an integer with thousands separators (1204 -> "1,204").
func FmtCount(n int64) string {
	neg := n < 0
	if neg {
		n = -n
	}
	s := fmt.Sprintf("%d", n)
	var b strings.Builder
	for i, r := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(r)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}

// Percent returns a whole-number percentage, or 0 when total is zero.
func Percent(part, total int64) string {
	if total <= 0 {
		return "0%"
	}
	p := math.Round(float64(part) * 100 / float64(total))
	return fmt.Sprintf("%.0f%%", p)
}

// Plural picks the singular or plural noun for a count.
func Plural(n int64, singular, plural string) string {
	if n == 1 {
		return fmt.Sprintf("%s %s", FmtCount(n), singular)
	}
	return fmt.Sprintf("%s %s", FmtCount(n), plural)
}

// PlainDeviceSummary writes a short, jargon-free description of a device from
// real 24-hour aggregates and destinations.
func PlainDeviceSummary(dev model.Device, s model.DeviceSummary, top []model.Destination) string {
	var parts []string
	kind := dev.DeviceType
	if kind == "" || kind == "Unknown" {
		kind = "device"
	} else {
		kind = strings.ToLower(kind)
	}
	vendor := dev.Vendor
	if vendor == "" || vendor == "Unknown" {
		vendor = "an unknown maker"
	}
	parts = append(parts, fmt.Sprintf("%s is a %s (%s) in Class %s (%s), currently at %s.",
		dev.Name(), kind, vendor, dev.PolicyClass, dev.PolicyClass.Label(), orDash(dev.CurrentIP)))

	if dev.IsQuarantined {
		parts = append(parts, "It is quarantined: all internet and LAN access is blocked.")
	} else if dev.IsLanOnly {
		parts = append(parts, "It is set to Local network only: it can talk to other LAN devices but not the internet.")
	}
	if dev.PolicyClass == model.ClassD {
		parts = append(parts, "It is still in the New / Guest class — confirm what it is and move it to a trusted class.")
	}
	if dev.BypassUntil > time.Now().Unix() {
		remaining := time.Until(time.Unix(dev.BypassUntil, 0))
		parts = append(parts, fmt.Sprintf("A temporary bypass is active for %s, so blocked domains are currently reachable.",
			HumanDuration(remaining)))
	}

	// Traffic in the last 24h.
	if s.BytesTotal24h > 0 {
		parts = append(parts, fmt.Sprintf("In the last 24 hours it uploaded %s and downloaded %s.",
			HumanBytes(s.BytesOut24h), HumanBytes(s.BytesIn24h)))
	} else {
		parts = append(parts, "No network traffic has been recorded for it in the last 24 hours.")
	}

	// DNS in the last 24h.
	if s.TotalDNS24h > 0 {
		blockedPart := fmt.Sprintf("it made %s; HomeSnitch blocked %s", Plural(s.TotalDNS24h, "DNS query", "DNS queries"), FmtCount(s.BlockedDNS24h))
		if s.BlockedDNS24h > 0 {
			blockedPart += fmt.Sprintf(" (%s)", Percent(s.BlockedDNS24h, s.TotalDNS24h))
		}
		if s.BypassedDNS24h > 0 {
			blockedPart += fmt.Sprintf(" and let %s through under the temporary bypass", FmtCount(s.BypassedDNS24h))
		}
		parts = append(parts, "For DNS, "+blockedPart+".")
	} else {
		parts = append(parts, "It has not used HomeSnitch for DNS in the last 24 hours.")
	}

	// Largest destination.
	if len(top) > 0 && top[0].DstIP != "" {
		d := top[0]
		where := ""
		switch {
		case d.Country == "LAN":
			where = " on your local network"
		case d.Country != "" && d.ASNOrg != "":
			where = fmt.Sprintf(" in %s (%s)", d.Country, d.ASNOrg)
		case d.Country != "":
			where = fmt.Sprintf(" in %s", d.Country)
		case d.ASNOrg != "" && !strings.HasPrefix(d.ASNOrg, "Unresolved"):
			where = fmt.Sprintf(" (%s)", d.ASNOrg)
		}
		hostLabel := fmt.Sprintf("%s:%d", d.DstIP, d.DstPort)
		if d.Domain != "" {
			hostLabel = fmt.Sprintf("%s (%s:%d)", d.Domain, d.DstIP, d.DstPort)
		}
		parts = append(parts, fmt.Sprintf("Its biggest destination was %s%s (%s total).",
			hostLabel, where, HumanBytes(d.Bytes)))
	}
	return strings.Join(parts, " ")
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "no current IP"
	}
	return s
}

// HumanDuration formats a positive duration coarsely ("14 min", "2 h 5 min").
func HumanDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	d = d.Round(time.Second)
	if d < time.Minute {
		return fmt.Sprintf("%d s", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%d min", int(d.Minutes()))
	}
	h := int(d / time.Hour)
	m := int((d % time.Hour) / time.Minute)
	if m == 0 {
		return fmt.Sprintf("%d h", h)
	}
	return fmt.Sprintf("%d h %d min", h, m)
}

// TopCountries summarizes distinct countries in a destination list, most
// frequent first, for plain-English alert text.
func TopCountries(dests []model.Destination) []string {
	seen := map[string]bool{}
	var out []string
	for _, d := range dests {
		if d.Country == "" || d.Country == "LAN" || seen[d.Country] {
			continue
		}
		seen[d.Country] = true
		out = append(out, d.Country)
	}
	sort.Strings(out)
	return out
}

// CountryName maps common ISO codes to English names, falling back to the code.
func CountryName(code string) string {
	switch strings.ToUpper(strings.TrimSpace(code)) {
	case "US":
		return "United States"
	case "GB":
		return "United Kingdom"
	case "CA":
		return "Canada"
	case "DE":
		return "Germany"
	case "FR":
		return "France"
	case "NL":
		return "Netherlands"
	case "IE":
		return "Ireland"
	case "JP":
		return "Japan"
	case "CN":
		return "China"
	case "RU":
		return "Russia"
	case "IN":
		return "India"
	case "BR":
		return "Brazil"
	case "AU":
		return "Australia"
	case "SE":
		return "Sweden"
	case "SG":
		return "Singapore"
	case "KR":
		return "South Korea"
	case "LAN":
		return "Your LAN"
	case "":
		return "Unknown"
	default:
		return strings.ToUpper(code)
	}
}

// ReceiptAssumptionText explains the estimate used for bytes saved.
func ReceiptAssumptionText(bytesPerBlock int64) string {
	return fmt.Sprintf("Estimated bytes saved assumes %s per blocked request and is a rough estimate, not a measurement.",
		HumanBytes(bytesPerBlock))
}
