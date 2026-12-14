package main

import (
	"encoding/json"
	"strings"
	"testing"
)

const splitBaseConfig = "[Interface]\nPrivateKey = cHJpdmF0ZQ==\nAddress = 10.2.0.2/32\n\n[Peer]\nPublicKey = cHVibGlj\nEndpoint = 192.0.2.1:51820\n"

func splitBox(t *testing.T, section string) map[string]any {
	t.Helper()
	opts := engineOptions{InterfaceName: "awg0", Address: "10.2.0.2/32", MTU: 1280, DNS: parseDNSList("10.2.0.1")}
	box, err := buildEngineConfig(splitBaseConfig+section, opts)
	if err != nil {
		t.Fatalf("buildEngineConfig: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(box, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func splitRules(t *testing.T, box map[string]any) []map[string]any {
	t.Helper()
	route := box["route"].(map[string]any)
	var rules []map[string]any
	for _, rule := range route["rules"].([]any) {
		rules = append(rules, rule.(map[string]any))
	}
	return rules
}

func TestSplitExcludeZonesGoDirect(t *testing.T) {
	box := splitBox(t, "\n[SplitTunnel]\nMode = exclude\nDomain = example.com\nDomainSuffix = ru\nDomainSuffix = xn--p1ai\nBypassInterface = eth0\nBypassMark = 333856\n")
	route := box["route"].(map[string]any)
	if route["final"] != endpointTag {
		t.Fatalf("final = %v, want %s", route["final"], endpointTag)
	}
	rules := splitRules(t, box)
	if rules[0]["action"] != "sniff" {
		t.Fatalf("first rule must sniff, got %v", rules[0])
	}
	if rules[1]["action"] != "hijack-dns" {
		t.Fatalf("DNS hijack must follow sniff, got %v", rules[1])
	}
	last := rules[len(rules)-1]
	suffixes, _ := json.Marshal(last["domain_suffix"])
	if string(suffixes) != `["ru","xn--p1ai"]` || last["outbound"] != directTag {
		t.Fatalf("zone rule = %v", last)
	}
	exact := rules[len(rules)-2]
	if exact["outbound"] != directTag {
		t.Fatalf("exact rule = %v", exact)
	}
	outbounds := box["outbounds"].([]any)
	direct := outbounds[0].(map[string]any)
	if direct["tag"] != directTag || direct["bind_interface"] != "eth0" || direct["routing_mark"] != float64(333856) {
		t.Fatalf("direct outbound = %v", direct)
	}
}

func TestSplitIncludeZonesUseTunnel(t *testing.T) {
	box := splitBox(t, "\n[SplitTunnel]\nMode = include\nDomainSuffix = ru\nIPCIDR = 203.0.113.0/24\nBypassInterface = Wi-Fi\n")
	route := box["route"].(map[string]any)
	if route["final"] != directTag {
		t.Fatalf("final = %v, want direct", route["final"])
	}
	var sawCIDR, sawZone bool
	for _, rule := range splitRules(t, box) {
		if rule["ip_cidr"] != nil && rule["outbound"] == endpointTag {
			sawCIDR = true
		}
		if rule["domain_suffix"] != nil && rule["outbound"] == endpointTag {
			sawZone = true
		}
	}
	if !sawCIDR || !sawZone {
		t.Fatalf("include rules missing: cidr=%v zone=%v", sawCIDR, sawZone)
	}
	direct := box["outbounds"].([]any)[0].(map[string]any)
	if _, ok := direct["routing_mark"]; ok {
		t.Fatalf("no mark was configured, got %v", direct)
	}
}

func TestSplitWithoutSectionKeepsConfig(t *testing.T) {
	box := splitBox(t, "")
	if _, ok := box["outbounds"]; ok {
		t.Fatal("no outbounds expected without domain rules")
	}
	for _, rule := range splitRules(t, box) {
		if rule["action"] == "sniff" {
			t.Fatal("sniffing must stay off without domain rules")
		}
	}
}

func TestSplitRejectsDamagedSection(t *testing.T) {
	for _, line := range []string{"Mode = sideways", "DomainSuffix = рф", "BypassMark = nope"} {
		_, err := parseTunnelConfig(splitBaseConfig + "\n[SplitTunnel]\n" + line + "\n")
		if err == nil || !strings.Contains(err.Error(), "line") {
			t.Fatalf("%q: expected a line error, got %v", line, err)
		}
	}
}
