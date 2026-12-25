package discovery

import (
	"sort"
	"strings"

	"github.com/homesnitch/homesnitch/internal/model"
)

// MergeSuggestion proposes merging a new randomized-MAC device into a recently
// seen logical device. It is advisory only; callers must never auto-merge.
type MergeSuggestion struct {
	SecondaryMAC string
	PrimaryID    string
	PrimaryMAC   string
	Score        float64
	Reason       string
}

// SuggestMerge compares a newly observed locally-administered MAC against
// existing devices. A match requires the same non-empty DHCP fingerprint plus
// either an identical hostname or strong mDNS service overlap (>=2 shared and
// Jaccard >= 0.5). Only devices seen within the last seven days qualify.
func SuggestMerge(obs model.DiscoveryObservation, existing []model.Device, now int64) *MergeSuggestion {
	if !IsLocallyAdministered(obs.MAC) || obs.DHCPFingerprint == "" {
		return nil
	}
	newHost := strings.ToLower(strings.TrimSpace(obs.Hostname))
	var best *MergeSuggestion
	for _, d := range existing {
		if NormalizeMAC(d.PrimaryMAC) == NormalizeMAC(obs.MAC) || d.LastSeen < now-7*86400 {
			continue
		}
		if d.DHCPFingerprint == "" || d.DHCPFingerprint != obs.DHCPFingerprint {
			continue
		}
		score := 0.0
		reason := ""
		oldHost := strings.ToLower(strings.TrimSpace(d.Hostname))
		if newHost != "" && oldHost == newHost {
			score = 0.85
			reason = "same DHCP fingerprint and hostname"
		}
		shared, union := serviceOverlap(obs.MDNSServices, d.MDNSServices)
		if shared >= 2 && union > 0 {
			j := float64(shared) / float64(union)
			if j >= 0.5 && 0.5+j*0.4 > score {
				score = 0.5 + j*0.4
				reason = "same DHCP fingerprint and strong mDNS service overlap"
			}
		}
		if score > 0 && (best == nil || score > best.Score || (score == best.Score && d.LastSeen > lastSeenOf(existing, best.PrimaryID))) {
			best = &MergeSuggestion{
				SecondaryMAC: NormalizeMAC(obs.MAC), PrimaryID: d.ID, PrimaryMAC: d.PrimaryMAC,
				Score: score, Reason: reason,
			}
		}
	}
	return best
}

func lastSeenOf(existing []model.Device, id string) int64 {
	for _, d := range existing {
		if d.ID == id {
			return d.LastSeen
		}
	}
	return 0
}

func serviceOverlap(a, b []string) (shared, union int) {
	setA := map[string]struct{}{}
	for _, s := range a {
		setA[strings.ToLower(s)] = struct{}{}
	}
	setB := map[string]struct{}{}
	for _, s := range b {
		setB[strings.ToLower(s)] = struct{}{}
	}
	all := map[string]struct{}{}
	for s := range setA {
		all[s] = struct{}{}
		if _, ok := setB[s]; ok {
			shared++
		}
	}
	for s := range setB {
		all[s] = struct{}{}
	}
	return shared, len(all)
}

// MergeServices returns the sorted union of two service lists.
func MergeServices(a, b []string) []string {
	set := map[string]struct{}{}
	for _, s := range append(append([]string{}, a...), b...) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			set[s] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
