package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

const (
	minMTU      = 576
	maxMTU      = 1500
	endpointTag = "proxy"
	tunTag      = "tun-in"
	resolverTag = "local"
)

// engineOptions are the values the CLI passes on the command line.
type engineOptions struct {
	InterfaceName string
	Address       string
	MTU           int
	// DNS are the tunnel resolvers. When set, every DNS query that enters
	// the tun is answered through them, whatever server it was sent to.
	DNS []netip.Addr
}

// parseDNSList reads the -dns flag ("1.1.1.1, 1.0.0.1"). Invalid entries
// are skipped so a typo cannot keep the tunnel from starting.
func parseDNSList(list string) []netip.Addr {
	var out []netip.Addr
	for _, item := range strings.Split(list, ",") {
		if addr, err := netip.ParseAddr(strings.TrimSpace(item)); err == nil {
			out = append(out, addr.Unmap())
		}
	}
	return out
}

func tunnelDNSTag(i int) string {
	return "tunnel-dns-" + strconv.Itoa(i)
}

type peerConfig struct {
	PublicKey    string
	PreSharedKey string
	Host         string
	Port         uint16
	AllowedIPs   []netip.Prefix
	Keepalive    string
	Reserved     []uint8
}

// tunnelConfig is a parsed WireGuard / AmneziaWG ini config.
type tunnelConfig struct {
	PrivateKey string
	Addresses  []netip.Prefix
	MTU        int
	ListenPort uint16
	AWG        map[string]string
	Peers      []peerConfig
	// NetShield lists the blocklists of the [NetShield] section.
	NetShield []netShieldRuleSet
	// Chain holds the [ProxyChain] hops, first hop first, as pasted.
	Chain []string
	// ChainOverrides maps a hop host name to the address the CLI resolved.
	ChainOverrides map[string]string
	// ChainEndpointAWG keeps AmneziaWG on the Proton endpoint behind the chain.
	ChainEndpointAWG bool
	// AWGExtra holds the AmneziaWG 2 options of [Interface].
	AWGExtra map[string]any
	// Split holds the [SplitTunnel] domain rules.
	Split splitConfig
}

// AmneziaWG keys, split by the JSON type the Throne sing-box fork expects.
var (
	awgIntKeys    = []string{"jc", "jmin", "jmax", "s1", "s2", "s3", "s4"}
	awgStringKeys = []string{"h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5"}
)

func isAWGKey(key string) bool {
	for _, k := range awgIntKeys {
		if k == key {
			return true
		}
	}
	for _, k := range awgStringKeys {
		if k == key {
			return true
		}
	}
	return false
}

func parsePrefixes(value string) ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if !strings.Contains(part, "/") {
			addr, err := netip.ParseAddr(part)
			if err != nil {
				return nil, fmt.Errorf("bad address %q: %w", part, err)
			}
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		prefix, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("bad prefix %q: %w", part, err)
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}

// parseTunnelConfig reads the ini config the CLI writes for the engine.
func parseTunnelConfig(config string) (*tunnelConfig, error) {
	cfg := &tunnelConfig{AWG: map[string]string{}}
	var peer *peerConfig
	inNetShield, inChain, inSplit := false, false, false

	for number, line := range strings.Split(config, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if strings.EqualFold(trimmed, "[Interface]") {
			peer, inNetShield, inChain, inSplit = nil, false, false, false
			continue
		}
		if strings.EqualFold(trimmed, "[Peer]") {
			cfg.Peers = append(cfg.Peers, peerConfig{})
			peer, inNetShield, inChain, inSplit = &cfg.Peers[len(cfg.Peers)-1], false, false, false
			continue
		}
		if strings.EqualFold(trimmed, "[NetShield]") {
			peer, inNetShield, inChain, inSplit = nil, true, false, false
			continue
		}
		if strings.EqualFold(trimmed, "[ProxyChain]") {
			peer, inNetShield, inChain, inSplit = nil, false, true, false
			continue
		}
		if strings.EqualFold(trimmed, "[SplitTunnel]") {
			peer, inNetShield, inChain, inSplit = nil, false, false, true
			continue
		}

		key, value, found := strings.Cut(trimmed, "=")
		if !found {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)

		if inNetShield {
			cfg.addNetShieldList(key, value)
			continue
		}
		if inChain {
			if err := cfg.addChainLine(key, value); err != nil {
				return nil, fmt.Errorf("line %d: %w", number+1, err)
			}
			continue
		}
		if inSplit {
			if err := cfg.addSplitLine(key, value); err != nil {
				return nil, fmt.Errorf("line %d: %w", number+1, err)
			}
			continue
		}

		if peer == nil {
			switch {
			case key == "privatekey":
				cfg.PrivateKey = value
			case key == "address":
				prefixes, err := parsePrefixes(value)
				if err != nil {
					return nil, fmt.Errorf("line %d: %w", number+1, err)
				}
				cfg.Addresses = append(cfg.Addresses, prefixes...)
			case key == "mtu":
				// The CLI stores whatever the user typed, so a value outside the
				// sane range is ignored instead of reaching the interface.
				if mtu, err := strconv.Atoi(value); err == nil && mtu >= minMTU && mtu <= maxMTU {
					cfg.MTU = mtu
				}
			case key == "listenport":
				port, err := strconv.ParseUint(value, 10, 16)
				if err != nil {
					return nil, fmt.Errorf("line %d: bad ListenPort %q", number+1, value)
				}
				cfg.ListenPort = uint16(port)
			case isAWGKey(key):
				if value != "" {
					cfg.AWG[key] = value
				}
			case value != "":
				if jsonKey, option, ok := awgExtraOption(normalizeKeyName(key), value); ok {
					if cfg.AWGExtra == nil {
						cfg.AWGExtra = map[string]any{}
					}
					cfg.AWGExtra[jsonKey] = option
				}
			}
			continue
		}

		switch key {
		case "publickey":
			peer.PublicKey = value
		case "presharedkey":
			peer.PreSharedKey = value
		case "endpoint":
			host, portText, err := net.SplitHostPort(value)
			if err != nil {
				return nil, fmt.Errorf("line %d: bad Endpoint %q: %w", number+1, value, err)
			}
			port, err := strconv.ParseUint(portText, 10, 16)
			if err != nil || port == 0 {
				return nil, fmt.Errorf("line %d: bad Endpoint port %q", number+1, portText)
			}
			peer.Host = host
			peer.Port = uint16(port)
		case "allowedips":
			prefixes, err := parsePrefixes(value)
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", number+1, err)
			}
			peer.AllowedIPs = append(peer.AllowedIPs, prefixes...)
		case "persistentkeepalive":
			if value != "" && !strings.EqualFold(value, "off") {
				peer.Keepalive = value
			}
		case "reserved":
			for _, part := range strings.Split(value, ",") {
				b, err := strconv.ParseUint(strings.TrimSpace(part), 10, 8)
				if err != nil {
					return nil, fmt.Errorf("line %d: bad Reserved %q", number+1, value)
				}
				peer.Reserved = append(peer.Reserved, uint8(b))
			}
		}
	}

	if cfg.PrivateKey == "" {
		return nil, fmt.Errorf("config has no PrivateKey")
	}
	if len(cfg.Peers) == 0 {
		return nil, fmt.Errorf("config has no [Peer]")
	}
	for i, p := range cfg.Peers {
		if p.PublicKey == "" || p.Host == "" {
			return nil, fmt.Errorf("peer %d needs PublicKey and Endpoint", i+1)
		}
	}
	return cfg, nil
}

func prefixStrings(prefixes []netip.Prefix) []string {
	out := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		out = append(out, p.String())
	}
	return out
}

func amneziaOptions(awg map[string]string) (map[string]any, error) {
	if len(awg) == 0 {
		return nil, nil
	}
	out := map[string]any{}
	for _, key := range awgIntKeys {
		value, ok := awg[key]
		if !ok {
			continue
		}
		number, err := strconv.Atoi(value)
		if err != nil || number < 0 {
			return nil, fmt.Errorf("AmneziaWG %s must be a non-negative number, got %q", strings.ToUpper(key[:1])+key[1:], value)
		}
		if number != 0 {
			out[key] = number
		}
	}
	for _, key := range awgStringKeys {
		if value, ok := awg[key]; ok {
			out[key] = value
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// buildOptions turns the parsed config into a sing-box config for the Throne
// core. The tun inbound does not route: routing.py owns routes, firewall and
// split tunneling, exactly as with the old amneziawg-go engine.
func buildOptions(cfg *tunnelConfig, opts engineOptions) (map[string]any, error) {
	mtu := opts.MTU
	if cfg.MTU > 0 {
		mtu = cfg.MTU
	}

	tunAddresses, err := parsePrefixes(opts.Address)
	if err != nil {
		return nil, err
	}
	if len(tunAddresses) == 0 {
		return nil, fmt.Errorf("no interface address")
	}
	endpointAddresses := cfg.Addresses
	if len(endpointAddresses) == 0 {
		endpointAddresses = tunAddresses
	}

	peers := make([]map[string]any, 0, len(cfg.Peers))
	for _, p := range cfg.Peers {
		allowed := p.AllowedIPs
		if len(allowed) == 0 {
			allowed = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
		}
		peer := map[string]any{
			"address":     p.Host,
			"port":        p.Port,
			"public_key":  p.PublicKey,
			"allowed_ips": prefixStrings(allowed),
		}
		if p.PreSharedKey != "" {
			peer["pre_shared_key"] = p.PreSharedKey
		}
		if p.Keepalive != "" {
			peer["persistent_keepalive_interval"] = p.Keepalive
		}
		if len(p.Reserved) > 0 {
			reserved := make([]int, len(p.Reserved))
			for i, b := range p.Reserved {
				reserved[i] = int(b)
			}
			peer["reserved"] = reserved
		}
		peers = append(peers, peer)
	}

	endpoint := map[string]any{
		"type":        "wireguard",
		"tag":         endpointTag,
		"mtu":         mtu,
		"address":     prefixStrings(endpointAddresses),
		"private_key": cfg.PrivateKey,
		"peers":       peers,
	}
	if cfg.ListenPort != 0 {
		endpoint["listen_port"] = cfg.ListenPort
	}
	awg, err := amneziaOptions(cfg.AWG)
	if err != nil {
		return nil, err
	}
	if awg = withAWGExtra(awg, cfg.AWGExtra); awg != nil {
		endpoint["amnezia_wg"] = awg
	}

	// The local resolver is only used when a peer endpoint is a domain name.
	dnsServers := []map[string]any{{"type": "local", "tag": resolverTag}}
	dns := map[string]any{}
	route := map[string]any{
		"final":                   endpointTag,
		"default_domain_resolver": resolverTag,
	}
	if len(opts.DNS) > 0 {
		// Without systemd-resolved or resolvconf, routing.py routes the system
		// resolvers into the tun. Hijacking port 53 answers those queries from
		// the tunnel DNS through the WireGuard endpoint, so no lookup leaks to
		// the physical network. A local NetShield hooks in here as DNS rules.
		for i, addr := range opts.DNS {
			dnsServers = append(dnsServers, map[string]any{
				"type":   "udp",
				"tag":    tunnelDNSTag(i),
				"server": addr.String(),
				"detour": endpointTag,
			})
		}
		dns["final"] = tunnelDNSTag(0)
		route["rules"] = []map[string]any{{"port": 53, "action": "hijack-dns"}}

		// NetShield only sees the queries that are hijacked above, so it needs
		// the tunnel resolvers too.
		if ruleSets, dnsRules := netShieldOptions(cfg.NetShield); len(ruleSets) > 0 {
			route["rule_set"] = ruleSets
			dns["rules"] = dnsRules
		}
	}
	dns["servers"] = dnsServers
	outbounds := applySplitRouting(route, cfg.Split)

	options := map[string]any{
		// Debug, because the WireGuard handshake lines the CLI checks are
		// logged at that level. logroute.go drops the rest.
		"log": map[string]any{"level": "debug", "timestamp": true},
		"dns": dns,
		"inbounds": []map[string]any{{
			"type":           "tun",
			"tag":            tunTag,
			"interface_name": opts.InterfaceName,
			"address":        prefixStrings(tunAddresses),
			"mtu":            mtu,
			// The system stack needs a spare address in the prefix for its NAT,
			// which a /32 tunnel address does not have.
			"stack":      "gvisor",
			"auto_route": false,
		}},
		"endpoints": []map[string]any{endpoint},
		"route":     route,
	}
	if len(outbounds) > 0 {
		options["outbounds"] = outbounds
	}
	return options, nil
}

// buildEngineConfig returns the sing-box config for what the CLI sent. A full
// sing-box JSON config is passed through unchanged, which is the hook for
// custom configs in any protocol the Throne core supports.
func buildEngineConfig(config string, opts engineOptions) ([]byte, error) {
	setup, err := buildEngineSetup(config, opts)
	if err != nil {
		return nil, err
	}
	return setup.Box, nil
}

// engineSetup is what the engine runs: the sing-box config and, when a
// proxy chain hop needs it, the Xray config.
type engineSetup struct {
	Box  []byte
	Xray string
}

func buildEngineSetup(config string, opts engineOptions) (*engineSetup, error) {
	trimmed := strings.TrimSpace(config)
	if strings.HasPrefix(trimmed, "{") {
		if !json.Valid([]byte(trimmed)) {
			return nil, fmt.Errorf("config looks like JSON but does not parse")
		}
		return &engineSetup{Box: []byte(trimmed)}, nil
	}
	cfg, err := parseTunnelConfig(config)
	if err != nil {
		return nil, err
	}
	warn := func(format string, args ...any) { fmt.Fprintf(os.Stderr, format, args...) }
	cfg.NetShield = usableRuleSets(cfg.NetShield, warn)
	if len(cfg.NetShield) > 0 && len(opts.DNS) == 0 {
		warn("[Engine] NetShield needs -dns; DNS queries are not filtered.\n")
	}
	options, err := buildOptions(cfg, opts)
	if err != nil {
		return nil, err
	}
	xrayConfig, err := applyChain(options, cfg)
	if err != nil {
		return nil, err
	}
	box, err := json.Marshal(options)
	if err != nil {
		return nil, err
	}
	return &engineSetup{Box: box, Xray: xrayConfig}, nil
}

// addChainLine reads one [ProxyChain] line: Hop = <base64 of the pasted
// proxy> or Override = host=ip[,ip].
func (cfg *tunnelConfig) addChainLine(key, value string) error {
	switch key {
	case "endpointobfuscation":
		cfg.ChainEndpointAWG = truthy(value)
	case "hop":
		source, err := decodeChainValue(value)
		if err != nil {
			return err
		}
		cfg.Chain = append(cfg.Chain, source)
	case "override":
		host, ips, found := strings.Cut(value, "=")
		ip := strings.TrimSpace(strings.Split(ips, ",")[0])
		if !found || strings.TrimSpace(host) == "" {
			return fmt.Errorf("bad Override %q, expected host=ip", value)
		}
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			return fmt.Errorf("bad Override address %q", ip)
		}
		if cfg.ChainOverrides == nil {
			cfg.ChainOverrides = map[string]string{}
		}
		cfg.ChainOverrides[strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))] = addr.String()
	}
	return nil
}
