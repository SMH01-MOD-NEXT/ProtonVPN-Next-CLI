package main

// NetShield blocks domains on this machine, the way the Android app does. The
// CLI writes one sing-box rule set per category and lists the active ones in a
// [NetShield] section of the tunnel config:
//
//	[NetShield]
//	malware = /home/user/.config/pvpn-next/netshield/malware.json
//	ads = /home/user/.config/pvpn-next/netshield/ads.json
//
// Each list becomes a DNS rule that rejects matching queries before they are
// forwarded to the tunnel resolver. Blocks are counted per category from the
// sing-box debug log; the domains themselves are never written anywhere.

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
)

// netShieldCategories is also the order of the DNS rules.
var netShieldCategories = []string{"malware", "ads", "trackers", "adult", "custom"}

const netShieldTagPrefix = "netshield-"

type netShieldRuleSet struct {
	Category string
	Path     string
}

func (r netShieldRuleSet) Tag() string {
	return netShieldTagPrefix + r.Category
}

func netShieldCategoryIndex(name string) int {
	for i, category := range netShieldCategories {
		if category == name {
			return i
		}
	}
	return -1
}

// addNetShieldList records one [NetShield] line. Unknown categories are
// ignored so an older engine still starts with a newer CLI, and the first
// line wins when a category is repeated.
func (c *tunnelConfig) addNetShieldList(category, path string) {
	if path == "" || netShieldCategoryIndex(category) < 0 {
		return
	}
	for _, existing := range c.NetShield {
		if existing.Category == category {
			return
		}
	}
	c.NetShield = append(c.NetShield, netShieldRuleSet{Category: category, Path: path})
}

// usableRuleSets keeps the lists sing-box can load. A missing file, or one
// that was replaced by a symlink or a directory, must not keep the tunnel from
// coming up, so that category is skipped and the reason goes to client.log.
func usableRuleSets(sets []netShieldRuleSet, warn func(format string, args ...any)) []netShieldRuleSet {
	out := make([]netShieldRuleSet, 0, len(sets))
	for _, set := range sets {
		info, err := os.Lstat(set.Path)
		if err != nil || !info.Mode().IsRegular() {
			warn("[Engine] NetShield: the %s list is not available, that category is not filtered.\n", set.Category)
			continue
		}
		out = append(out, set)
	}
	return out
}

// netShieldOptions returns the route rule sets and the DNS rules for the
// active lists.
func netShieldOptions(sets []netShieldRuleSet) (ruleSets []map[string]any, dnsRules []map[string]any) {
	for _, set := range sets {
		ruleSets = append(ruleSets, map[string]any{
			"type":   "local",
			"tag":    set.Tag(),
			"format": "source",
			"path":   set.Path,
		})
		dnsRules = append(dnsRules, map[string]any{
			"rule_set": []string{set.Tag()},
			"action":   "reject",
		})
	}
	return ruleSets, dnsRules
}

// The DNS router logs "match[N] rule_set=netshield-ads => reject" at debug
// level for every query a list rejects.
var netShieldRejectPattern = regexp.MustCompile(`(?i)rule_set=netshield-(malware|ads|trackers|adult|custom)\b.*=>\s*reject`)

// netShieldStats counts rejected queries since the engine started, which is
// the length of one VPN session.
type netShieldStats struct {
	counts [5]atomic.Uint64
}

// blockStats is shared by the log pump and the IPC server.
var blockStats = &netShieldStats{}

// record counts line if it is a NetShield rejection.
func (s *netShieldStats) record(line string) bool {
	if !strings.Contains(strings.ToLower(line), netShieldTagPrefix) {
		return false
	}
	match := netShieldRejectPattern.FindStringSubmatch(line)
	if match == nil {
		return false
	}
	index := netShieldCategoryIndex(strings.ToLower(match[1]))
	if index < 0 {
		return false
	}
	s.counts[index].Add(1)
	return true
}

// reset starts a new count when the engine receives a new tunnel over IPC,
// so the GUI shows numbers for the current session only.
func (s *netShieldStats) reset() {
	for i := range s.counts {
		s.counts[i].Store(0)
	}
}

func (s *netShieldStats) snapshot() map[string]uint64 {
	out := make(map[string]uint64, len(netShieldCategories))
	for i, category := range netShieldCategories {
		out[category] = s.counts[i].Load()
	}
	return out
}

// statsReply answers the STATS IPC command with one JSON line.
func (s *netShieldStats) statsReply() []byte {
	data, err := json.Marshal(s.snapshot())
	if err != nil {
		return []byte(fmt.Sprintf("ERROR: %v\n", err))
	}
	return append(data, '\n')
}
