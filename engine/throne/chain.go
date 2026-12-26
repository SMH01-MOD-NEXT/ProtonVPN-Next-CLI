package main

// The proxy chain: tun -> Proton WireGuard -> proxy-1 -> ... -> proxy-N ->
// internet, the same order as the Android app. sing-box hops chain through
// detour; Xray VLESS hops run in one Xray instance joined to sing-box by
// password-protected SOCKS bridges on 127.0.0.1, as Throne does it
// (generate_chain.cpp, generate_xray.cpp).

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

func chainTag(i int) string { return "proxy-" + strconv.Itoa(i+1) }

// decodeChainValue reads a base64 Hop value from the [ProxyChain] section.
func decodeChainValue(value string) (string, error) {
	data, err := decodeBase64Loose(value)
	if err != nil {
		return "", fmt.Errorf("a proxy chain hop is not valid base64: %v", err)
	}
	return string(data), nil
}

// parseChainHops parses the stored hop texts, one proxy each.
func parseChainHops(sources []string) ([]*proxyHop, error) {
	if len(sources) == 0 {
		return nil, errors.New("proxy chain is empty")
	}
	if len(sources) > maxChainHops {
		return nil, fmt.Errorf("a proxy chain is limited to %d hops", maxChainHops)
	}
	hops := make([]*proxyHop, 0, len(sources))
	for i, source := range sources {
		parsed, err := parseProxyEntry(source)
		if err != nil {
			return nil, fmt.Errorf("hop %d: %w", i+1, err)
		}
		if len(parsed) != 1 {
			return nil, fmt.Errorf("hop %d: expected exactly one proxy, got %d", i+1, len(parsed))
		}
		hops = append(hops, parsed[0])
	}
	return hops, nil
}

func setIfEmpty(m map[string]any, key string, value any) {
	if m == nil {
		return
	}
	if current, ok := m[key]; !ok || current == nil || current == "" {
		m[key] = value
	}
}

// applyServerOverride swaps a hop's host name for the address the CLI
// resolved before the tunnel came up, so nothing has to be resolved through
// the tunnel the chain carries. TLS and HTTP keep the name.
func applyServerOverride(hop *proxyHop, overrides map[string]string) {
	host := strings.ToLower(strings.TrimSuffix(hop.Server, "."))
	if _, err := netip.ParseAddr(host); err == nil {
		return
	}
	ip, ok := overrides[host]
	if !ok || ip == "" {
		return
	}
	if hop.Box != nil {
		box := hop.Box
		switch box["type"] {
		case "wireguard":
			if peers, ok := box["peers"].([]any); ok && len(peers) > 0 {
				if peer := anyMap(peers[0]); peer != nil {
					peer["address"] = ip
				}
			}
		case "masque":
			box["server"] = ip
		default:
			box["server"] = ip
			if tls := anyMap(box["tls"]); tls != nil && tls["enabled"] == true {
				setIfEmpty(tls, "server_name", hop.Server)
			}
			if transport := anyMap(box["transport"]); transport != nil {
				switch transport["type"] {
				case "ws":
					headers := anyMap(transport["headers"])
					if headers == nil {
						headers = map[string]any{}
						transport["headers"] = headers
					}
					setIfEmpty(headers, "Host", hop.Server)
				case "httpupgrade":
					setIfEmpty(transport, "host", hop.Server)
				case "http":
					setIfEmpty(transport, "host", []string{hop.Server})
				}
			}
		}
		delete(box, "domain_resolver")
	}
	if hop.Xray != nil {
		settings := anyMap(hop.Xray["settings"])
		if vnext, ok := settings["vnext"].([]any); ok && len(vnext) > 0 {
			anyMap(vnext[0])["address"] = ip
		} else if settings != nil {
			settings["address"] = ip
		}
		stream := anyMap(hop.Xray["streamSettings"])
		switch stream["security"] {
		case "tls":
			if stream["tlsSettings"] == nil {
				stream["tlsSettings"] = map[string]any{}
			}
			setIfEmpty(anyMap(stream["tlsSettings"]), "serverName", hop.Server)
		case "reality":
			setIfEmpty(anyMap(stream["realitySettings"]), "serverName", hop.Server)
		}
		for _, key := range []string{"wsSettings", "httpupgradeSettings", "xhttpSettings"} {
			setIfEmpty(anyMap(stream[key]), "host", hop.Server)
		}
	}
	hop.Server = ip
}

// freeLoopbackPort finds a port free for both TCP and UDP on 127.0.0.1, which
// a SOCKS bridge needs for UDP ASSOCIATE.
func freeLoopbackPort() (int, error) {
	for attempt := 0; attempt < 20; attempt++ {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0, err
		}
		port := listener.Addr().(*net.TCPAddr).Port
		packet, err := net.ListenPacket("udp", "127.0.0.1:"+strconv.Itoa(port))
		listener.Close()
		if err != nil {
			continue
		}
		packet.Close()
		return port, nil
	}
	return 0, errors.New("no free local port for the Xray bridge")
}

func randomSecret() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func copyMap(m map[string]any) map[string]any {
	data, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(data, &out)
	return out
}

// chainParts are what a chain adds to the sing-box config.
type chainParts struct {
	Endpoints []map[string]any
	Outbounds []map[string]any
	Inbounds  []map[string]any
	Rules     []map[string]any
	// Xray is the Xray config when a hop needs Xray, else "".
	Xray string
}

// buildChainParts lays the hops out with detours; hop i dials through hop
// i+1 and the last one dials directly.
func buildChainParts(hops []*proxyHop, overrides map[string]string) (*chainParts, error) {
	parts := &chainParts{}
	var xrayInbounds, xrayOutbounds, xrayRules []any
	secret := randomSecret()
	for i, hop := range hops {
		applyServerOverride(hop, overrides)
		tag := chainTag(i)
		next := ""
		if i+1 < len(hops) {
			next = chainTag(i + 1)
		}
		if hop.Core != coreXray {
			object := copyMap(hop.Box)
			object["tag"] = tag
			if next != "" {
				object["detour"] = next
			}
			if hop.Endpoint {
				parts.Endpoints = append(parts.Endpoints, object)
			} else {
				parts.Outbounds = append(parts.Outbounds, object)
			}
			continue
		}
		// sing-box reaches this Xray hop through a SOCKS inbound of Xray.
		port, err := freeLoopbackPort()
		if err != nil {
			return nil, err
		}
		parts.Outbounds = append(parts.Outbounds, map[string]any{
			"type": "socks", "tag": tag, "server": "127.0.0.1", "server_port": port,
			"username": secret, "password": secret,
		})
		xrayTag := "x-" + tag
		inboundTag := xrayTag + "-inbound"
		xrayInbounds = append(xrayInbounds, map[string]any{
			"tag": inboundTag, "listen": "127.0.0.1", "port": port, "protocol": "socks",
			"settings": map[string]any{
				"auth": "password", "udp": true,
				"accounts": []any{map[string]any{"user": secret, "pass": secret}},
			},
		})
		xrayRules = append(xrayRules, map[string]any{"type": "field", "inboundTag": []any{inboundTag}, "outboundTag": xrayTag})
		outbound := copyMap(hop.Xray)
		outbound["tag"] = xrayTag
		if next != "" {
			dialer := "x-" + next
			if hops[i+1].Core != coreXray {
				// Back to sing-box through a SOCKS inbound of sing-box.
				bridgePort, err := freeLoopbackPort()
				if err != nil {
					return nil, err
				}
				bridgeTag := "bridge-" + next
				parts.Inbounds = append(parts.Inbounds, map[string]any{
					"type": "socks", "tag": bridgeTag, "listen": "127.0.0.1", "listen_port": bridgePort,
					"users": []any{map[string]any{"username": secret, "password": secret}},
				})
				parts.Rules = append(parts.Rules, map[string]any{"inbound": []string{bridgeTag}, "action": "route", "outbound": next})
				dialer = "x-" + bridgeTag
				xrayOutbounds = append(xrayOutbounds, map[string]any{
					"tag": dialer, "protocol": "socks",
					// Current Xray takes the flat form; "servers" was removed.
					"settings": map[string]any{
						"address": "127.0.0.1", "port": bridgePort,
						"user": secret, "pass": secret,
					},
				})
			}
			stream := anyMap(outbound["streamSettings"])
			if stream == nil {
				stream = map[string]any{}
				outbound["streamSettings"] = stream
			}
			sockopt := anyMap(stream["sockopt"])
			if sockopt == nil {
				sockopt = map[string]any{}
				stream["sockopt"] = sockopt
			}
			// Xray removed outbound proxySettings; dialerProxy replaces it.
			sockopt["dialerProxy"] = dialer
		}
		xrayOutbounds = append([]any{outbound}, xrayOutbounds...)
	}
	if len(xrayInbounds) > 0 {
		config := map[string]any{
			"log":       map[string]any{"loglevel": "warning"},
			"inbounds":  xrayInbounds,
			"outbounds": xrayOutbounds,
			"routing":   map[string]any{"domainStrategy": "AsIs", "rules": xrayRules},
		}
		data, err := json.Marshal(config)
		if err != nil {
			return nil, err
		}
		parts.Xray = string(data)
	}
	return parts, nil
}

// applyChain hooks the chain into the options buildOptions made: the Proton
// endpoint dials through proxy-1. AmneziaWG obfuscation is left off unless the
// user asked for it, as on Android, because the proxies already hide the
// WireGuard traffic.
func applyChain(options map[string]any, cfg *tunnelConfig) (string, error) {
	if len(cfg.Chain) == 0 {
		return "", nil
	}
	hops, err := parseChainHops(cfg.Chain)
	if err != nil {
		return "", err
	}
	parts, err := buildChainParts(hops, cfg.ChainOverrides)
	if err != nil {
		return "", err
	}
	endpoints, _ := options["endpoints"].([]map[string]any)
	if len(endpoints) == 0 {
		return "", errors.New("no WireGuard endpoint to chain")
	}
	endpoints[0]["detour"] = chainTag(0)
	if !cfg.ChainEndpointAWG {
		delete(endpoints[0], "amnezia_wg")
	}
	options["endpoints"] = append(endpoints, parts.Endpoints...)
	if len(parts.Outbounds) > 0 {
		// Keep the split tunneling direct outbound next to the chain's.
		existing, _ := options["outbounds"].([]map[string]any)
		options["outbounds"] = append(existing, parts.Outbounds...)
	}
	if len(parts.Inbounds) > 0 {
		inbounds, _ := options["inbounds"].([]map[string]any)
		options["inbounds"] = append(inbounds, parts.Inbounds...)
	}
	if len(parts.Rules) > 0 {
		route, _ := options["route"].(map[string]any)
		rules, _ := route["rules"].([]map[string]any)
		// Bridge traffic must not meet the tun's DNS hijack.
		route["rules"] = append(parts.Rules, rules...)
	}
	return parts.Xray, nil
}
