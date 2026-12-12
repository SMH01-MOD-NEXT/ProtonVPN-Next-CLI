package main

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
)

// ruleSetFile is what pvpn_cli/netshield.py writes for every category.
const ruleSetFile = `{"version": 3, "rules": [{"domain_suffix": ["ads.example", "tracker.test"]}]}`

func writeRuleSet(t *testing.T, dir, category string) string {
	t.Helper()
	path := filepath.Join(dir, category+".json")
	if err := os.WriteFile(path, []byte(ruleSetFile), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func netShieldConfig(lines ...string) string {
	return cliConfig + "\n[NetShield]\n" + strings.Join(lines, "\n") + "\n"
}

var dnsOptions = engineOptions{
	InterfaceName: "awg0",
	Address:       "10.2.0.2/32",
	MTU:           1280,
	DNS:           []netip.Addr{netip.MustParseAddr("10.2.0.1")},
}

func TestNetShieldSectionParsed(t *testing.T) {
	cfg, err := parseTunnelConfig(netShieldConfig(
		"malware = /tmp/a b/malware.json",
		"ADS = C:\\Users\\Jane Doe\\netshield\\ads.json",
		"phishing = /tmp/unknown.json",
		"malware = /tmp/duplicate.json",
		"trackers =",
	))
	if err != nil {
		t.Fatal(err)
	}
	want := []netShieldRuleSet{
		{Category: "malware", Path: "/tmp/a b/malware.json"},
		{Category: "ads", Path: `C:\Users\Jane Doe\netshield\ads.json`},
	}
	if len(cfg.NetShield) != len(want) {
		t.Fatalf("NetShield = %v, want %v", cfg.NetShield, want)
	}
	for i := range want {
		if cfg.NetShield[i] != want[i] {
			t.Errorf("NetShield[%d] = %v, want %v", i, cfg.NetShield[i], want[i])
		}
	}
	// The section must not leak into the peer that precedes it.
	if len(cfg.Peers) != 1 || cfg.Peers[0].Host != "185.159.157.1" || cfg.Peers[0].Port != 51820 {
		t.Fatalf("peer changed: %v", cfg.Peers)
	}
}

func TestNetShieldBuildsRejectRules(t *testing.T) {
	dir := t.TempDir()
	malware := writeRuleSet(t, dir, "malware")
	custom := writeRuleSet(t, dir, "custom")
	content, err := buildEngineConfig(netShieldConfig("malware = "+malware, "custom = "+custom), dnsOptions)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(content, &out); err != nil {
		t.Fatal(err)
	}

	dns := out["dns"].(map[string]any)
	rules := dns["rules"].([]any)
	if len(rules) != 2 {
		t.Fatalf("dns.rules = %v", rules)
	}
	for i, tag := range []string{"netshield-malware", "netshield-custom"} {
		rule := rules[i].(map[string]any)
		sets := rule["rule_set"].([]any)
		if rule["action"] != "reject" || len(sets) != 1 || sets[0] != tag {
			t.Errorf("dns.rules[%d] = %v, want a reject for %s", i, rule, tag)
		}
	}

	route := out["route"].(map[string]any)
	ruleSets := route["rule_set"].([]any)
	first := ruleSets[0].(map[string]any)
	if first["type"] != "local" || first["format"] != "source" || first["path"] != malware {
		t.Fatalf("route.rule_set[0] = %v", first)
	}
	// Queries only reach the DNS rules through the hijack.
	hijack := route["rules"].([]any)[0].(map[string]any)
	if hijack["action"] != "hijack-dns" {
		t.Fatalf("hijack-dns rule lost: %v", route["rules"])
	}

	options := parseWithSingBox(t, content)
	if len(options.Route.RuleSet) != 2 || len(options.DNS.Rules) != 2 {
		t.Fatalf("sing-box sees %d rule sets and %d DNS rules", len(options.Route.RuleSet), len(options.DNS.Rules))
	}
}

func TestNetShieldNeedsTunnelDNS(t *testing.T) {
	path := writeRuleSet(t, t.TempDir(), "ads")
	out := buildMap(t, netShieldConfig("ads = "+path))
	if _, ok := out["route"].(map[string]any)["rule_set"]; ok {
		t.Fatalf("rule sets without -dns would never match: %v", out["route"])
	}
	if _, ok := out["dns"].(map[string]any)["rules"]; ok {
		t.Fatalf("dns rules without -dns: %v", out["dns"])
	}
}

func TestNetShieldSkipsUnusableLists(t *testing.T) {
	dir := t.TempDir()
	ads := writeRuleSet(t, dir, "ads")
	link := filepath.Join(dir, "trackers.json")
	if err := os.Symlink(ads, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	sets := []netShieldRuleSet{
		{Category: "malware", Path: filepath.Join(dir, "missing.json")},
		{Category: "ads", Path: ads},
		{Category: "trackers", Path: link},
		{Category: "adult", Path: dir},
	}
	var warnings []string
	got := usableRuleSets(sets, func(format string, args ...any) {
		warnings = append(warnings, format)
	})
	if len(got) != 1 || got[0].Category != "ads" {
		t.Fatalf("usable = %v", got)
	}
	if len(warnings) != 3 {
		t.Fatalf("warnings = %v", warnings)
	}
	for _, warning := range warnings {
		if strings.Contains(warning, dir) {
			t.Errorf("warning leaks the path: %q", warning)
		}
	}
}

func TestRuleSetFileAcceptedBySingBox(t *testing.T) {
	compat, err := singjson.UnmarshalExtended[option.PlainRuleSetCompat]([]byte(ruleSetFile))
	if err != nil {
		t.Fatalf("sing-box rejected the rule set: %v", err)
	}
	plain, err := compat.Upgrade()
	if err != nil {
		t.Fatalf("rule set version is not supported: %v", err)
	}
	if len(plain.Rules) != 1 {
		t.Fatalf("rules = %v", plain.Rules)
	}
}

func TestNetShieldStatsCountRejects(t *testing.T) {
	stats := &netShieldStats{}
	lines := map[string]bool{
		"DEBUG[0012] [1234 0ms] dns: match[0] rule_set=netshield-ads => reject":               true,
		"+0100 2026-12-12 16:00:00 DEBUG dns: match[1] rule_set=netshield-TRACKERS => reject": true,
		"DEBUG[0012] dns: match[2] rule_set=netshield-malware => reject(drop)":                true,
		"DEBUG[0012] dns: match[3] rule_set=netshield-custom => reject":                       true,
		"DEBUG[0012] dns: match[0] rule_set=netshield-ads => route(proxy)":                    false,
		"DEBUG[0012] dns: match[0] rule_set=netshield-adsx => reject":                         false,
		"DEBUG[0012] dns: lookup succeed for example.com":                                     false,
	}
	for line, want := range lines {
		if got := stats.record(line); got != want {
			t.Errorf("record(%q) = %v, want %v", line, got, want)
		}
	}
	snapshot := stats.snapshot()
	for category, want := range map[string]uint64{"malware": 1, "ads": 1, "trackers": 1, "adult": 0, "custom": 1} {
		if snapshot[category] != want {
			t.Errorf("%s = %d, want %d", category, snapshot[category], want)
		}
	}
	var reply map[string]uint64
	if err := json.Unmarshal(stats.statsReply(), &reply); err != nil || reply["ads"] != 1 {
		t.Fatalf("STATS reply = %v (%v)", reply, err)
	}
}

func TestNetShieldStatsResetForNewSession(t *testing.T) {
	stats := &netShieldStats{}
	stats.record("DEBUG dns: match[0] rule_set=netshield-malware => reject")
	stats.record("DEBUG dns: match[0] rule_set=netshield-ads => reject")
	stats.reset()
	for category, count := range stats.snapshot() {
		if count != 0 {
			t.Errorf("%s = %d after reset", category, count)
		}
	}
}

func TestPumpLogsCountsNetShieldWithoutLoggingDomains(t *testing.T) {
	input := strings.Join([]string{
		"DEBUG[0001] dns: exchange blocked-ads.example. IN A",
		"DEBUG[0001] dns: match[1] rule_set=netshield-ads => reject",
		"DEBUG[0001] dns: response rejected for blocked-ads.example. IN A",
		"DEBUG[0001] endpoint/wireguard[proxy]: peer(a…b) - Received handshake response",
	}, "\n")
	stats := &netShieldStats{}
	var stdout, stderr bytes.Buffer
	pumpLogs(strings.NewReader(input), &stdout, &stderr, stats)
	if stats.snapshot()["ads"] != 1 {
		t.Fatalf("ads = %d", stats.snapshot()["ads"])
	}
	if logged := stdout.String() + stderr.String(); strings.Contains(logged, "netshield") || strings.Contains(logged, "blocked-ads") {
		t.Errorf("a NetShield block reached the logs: %q", logged)
	}
	if !strings.Contains(stdout.String(), "Received handshake response") {
		t.Errorf("stdout = %q", stdout.String())
	}
}
