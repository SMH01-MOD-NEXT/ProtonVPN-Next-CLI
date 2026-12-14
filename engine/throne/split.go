package main

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Split tunneling by domain, ported from AwgBoxConfigGenerator.kt in the
// Android client. The CLI writes a [SplitTunnel] section when a domain rule
// has to be matched by name: exact names (example.com) and whole zones
// (*.ru, *.рф stored as xn--p1ai). The engine sniffs the name from TLS, HTTP
// and QUIC and routes the connection to the tunnel or the direct outbound.

const (
	directTag        = "direct"
	splitModeExclude = "exclude"
	splitModeInclude = "include"
)

type splitConfig struct {
	Mode            string
	Domains         []string
	Suffixes        []string
	CIDRs           []netip.Prefix
	BypassInterface string
	BypassMark      uint32
}

func (s splitConfig) active() bool {
	return len(s.Domains) > 0 || len(s.Suffixes) > 0
}

func (s splitConfig) include() bool {
	return s.Mode == splitModeInclude
}

// splitDomainValue checks one name of the section. The CLI already stores
// IDNA, so anything outside the DNS alphabet means a damaged config.
func splitDomainValue(value string) (string, error) {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	name = strings.TrimPrefix(strings.TrimPrefix(name, "*"), ".")
	if name == "" || len(name) > 253 {
		return "", fmt.Errorf("bad domain %q", value)
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return "", fmt.Errorf("bad domain %q", value)
		}
	}
	return name, nil
}

// addSplitLine reads one [SplitTunnel] line.
func (cfg *tunnelConfig) addSplitLine(key, value string) error {
	split := &cfg.Split
	switch key {
	case "mode":
		mode := strings.ToLower(value)
		if mode != splitModeExclude && mode != splitModeInclude {
			return fmt.Errorf("bad split Mode %q", value)
		}
		split.Mode = mode
	case "domain":
		name, err := splitDomainValue(value)
		if err != nil {
			return err
		}
		split.Domains = appendUnique(split.Domains, name)
	case "domainsuffix":
		name, err := splitDomainValue(value)
		if err != nil {
			return err
		}
		split.Suffixes = appendUnique(split.Suffixes, name)
	case "ipcidr":
		prefixes, err := parsePrefixes(value)
		if err != nil {
			return err
		}
		split.CIDRs = append(split.CIDRs, prefixes...)
	case "bypassinterface":
		if strings.ContainsAny(value, "\x00\r\n") || len(value) > 256 {
			return fmt.Errorf("bad BypassInterface %q", value)
		}
		split.BypassInterface = value
	case "bypassmark":
		mark, err := strconv.ParseUint(value, 0, 32)
		if err != nil {
			return fmt.Errorf("bad BypassMark %q", value)
		}
		split.BypassMark = uint32(mark)
	}
	return nil
}

func appendUnique(list []string, value string) []string {
	for _, existing := range list {
		if existing == value {
			return list
		}
	}
	return append(list, value)
}

// applySplitRouting adds the sniff action, the domain rules and the direct
// outbound to the route of buildOptions, and returns the outbounds.
//
// Exclude mode: matching names leave through the direct outbound, the rest
// keeps the default final, the WireGuard endpoint.
// Include mode: routing.py sends everything into the tun, matching names and
// the selected networks go to the endpoint, the rest leaves directly.
func applySplitRouting(route map[string]any, split splitConfig) []map[string]any {
	if !split.active() {
		return nil
	}
	direct := map[string]any{"type": "direct", "tag": directTag}
	if split.BypassInterface != "" {
		// Without it the direct dial would follow the tunnel's /1 routes
		// straight back into the tun.
		direct["bind_interface"] = split.BypassInterface
	}
	if split.BypassMark != 0 {
		// Linux: the kill switch accepts the split mark, and the policy rule
		// of app exclusions sends marked packets to the physical gateway.
		direct["routing_mark"] = split.BypassMark
	}

	target := directTag
	if split.include() {
		target = endpointTag
		route["final"] = directTag
	}

	existing, _ := route["rules"].([]map[string]any)
	rules := []map[string]any{{"action": "sniff"}}
	rules = append(rules, existing...)
	if split.include() && len(split.CIDRs) > 0 {
		rules = append(rules, map[string]any{
			"ip_cidr":  prefixStrings(split.CIDRs),
			"action":   "route",
			"outbound": endpointTag,
		})
	}
	if len(split.Domains) > 0 {
		rules = append(rules, map[string]any{
			"domain":   split.Domains,
			"action":   "route",
			"outbound": target,
		})
	}
	if len(split.Suffixes) > 0 {
		rules = append(rules, map[string]any{
			"domain_suffix": split.Suffixes,
			"action":        "route",
			"outbound":      target,
		})
	}
	route["rules"] = rules
	return []map[string]any{direct}
}
