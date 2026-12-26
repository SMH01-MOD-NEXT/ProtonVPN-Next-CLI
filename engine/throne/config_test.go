package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
)

// cliConfig mirrors what pvpn_cli/cli/commands/connection.py writes.
const cliConfig = `[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.2.0.2/32
DNS = 10.2.0.1
MTU = 1320
Jc = 3
Jmin = 1
Jmax = 3
S1 = 0
S2 = 0
S3 = 0
S4 = 0
H1 = 1
H2 = 2
H3 = 3
H4 = 4
I1 = <b 0xc2000000011a>
I2 = 
I3 = 
I4 = 
I5 = 

[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
Endpoint = 185.159.157.1:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
`

var testOptions = engineOptions{InterfaceName: "awg0", Address: "10.2.0.2/32", MTU: 1280}

func buildMap(t *testing.T, config string) map[string]any {
	t.Helper()
	content, err := buildEngineConfig(config, testOptions)
	if err != nil {
		t.Fatalf("buildEngineConfig: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(content, &out); err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	return out
}

func firstOf(t *testing.T, m map[string]any, key string) map[string]any {
	t.Helper()
	list, ok := m[key].([]any)
	if !ok || len(list) == 0 {
		t.Fatalf("%s missing in %v", key, m)
	}
	return list[0].(map[string]any)
}

func parseWithSingBox(t *testing.T, content []byte) option.Options {
	t.Helper()
	ctx := box.Context(context.Background(), include.InboundRegistry(), include.OutboundRegistry(), include.EndpointRegistry(), include.DNSTransportRegistry(), include.ServiceRegistry(), include.CertificateProviderRegistry())
	options, err := singjson.UnmarshalExtendedContext[option.Options](ctx, content)
	if err != nil {
		t.Fatalf("sing-box rejected the config: %v\n%s", err, content)
	}
	return options
}

func TestCLIConfigConverts(t *testing.T) {
	out := buildMap(t, cliConfig)

	tun := firstOf(t, out, "inbounds")
	if tun["type"] != "tun" || tun["interface_name"] != "awg0" || tun["stack"] != "gvisor" {
		t.Fatalf("bad tun inbound: %v", tun)
	}
	if tun["auto_route"] != false {
		t.Fatalf("routing.py owns routes, auto_route must be false: %v", tun)
	}
	if tun["mtu"].(float64) != 1320 {
		t.Fatalf("MTU from the config must win over -mtu: %v", tun["mtu"])
	}

	endpoint := firstOf(t, out, "endpoints")
	if endpoint["type"] != "wireguard" || endpoint["tag"] != endpointTag {
		t.Fatalf("bad endpoint: %v", endpoint)
	}
	if endpoint["private_key"] != "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=" {
		t.Fatalf("private key lost: %v", endpoint["private_key"])
	}

	peer := firstOf(t, endpoint, "peers")
	if peer["address"] != "185.159.157.1" || peer["port"].(float64) != 51820 {
		t.Fatalf("bad peer endpoint: %v", peer)
	}
	if peer["persistent_keepalive_interval"] != "25" {
		t.Fatalf("keepalive lost: %v", peer)
	}

	awg := endpoint["amnezia_wg"].(map[string]any)
	for key, want := range map[string]any{"jc": 3.0, "jmin": 1.0, "jmax": 3.0, "h1": "1", "h4": "4", "i1": "<b 0xc2000000011a>"} {
		if awg[key] != want {
			t.Errorf("amnezia_wg.%s = %v, want %v", key, awg[key], want)
		}
	}
	for _, key := range []string{"s1", "i2", "i5"} {
		if _, ok := awg[key]; ok {
			t.Errorf("empty or zero %s must be skipped: %v", key, awg)
		}
	}

	route := out["route"].(map[string]any)
	if route["final"] != endpointTag {
		t.Fatalf("traffic must go to the tunnel: %v", route)
	}
}

func TestOutputAcceptedBySingBox(t *testing.T) {
	content, err := buildEngineConfig(cliConfig, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	options := parseWithSingBox(t, content)
	if len(options.Inbounds) != 1 || len(options.Endpoints) != 1 {
		t.Fatalf("unexpected layout: %d inbounds, %d endpoints", len(options.Inbounds), len(options.Endpoints))
	}
	wg, ok := options.Endpoints[0].Options.(*option.WireGuardEndpointOptions)
	if !ok {
		t.Fatalf("endpoint options are %T", options.Endpoints[0].Options)
	}
	if wg.AmneziaWG == nil {
		t.Fatal("AmneziaWG options were dropped by the parser")
	}
	if len(wg.Peers) != 1 || wg.Peers[0].Port != 51820 {
		t.Fatalf("peer parsed wrong: %+v", wg.Peers)
	}
}

// The CLI writes the keys of the stored parameter string capitalized.
func TestCLIConfigWithAWG2Settings(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	config := strings.NewReplacer(
		"H4 = 4\n", "H4 = 4\nHeaderprotectionkey = "+key+"\nContentpaddingaddition = 10-20\nRekeyaftertime = 100-140\n"+
			"Rekeytimeout = 5\nRejectaftertime = 180\nKeepalivetimeout = 10\nMaxhandshakeattempts = 18\n",
		"PersistentKeepalive = 25", "PersistentKeepalive = 20-30",
	).Replace(cliConfig)
	out := buildMap(t, config)

	endpoint := firstOf(t, out, "endpoints")
	awg := endpoint["amnezia_wg"].(map[string]any)
	for name, want := range map[string]any{
		"jc": 3.0, "header_protection_key": key, "content_padding_addition": "10-20", "rekey_after_time": "100-140",
		"rekey_timeout": "5", "reject_after_time": "180", "keepalive_timeout": "10", "max_handshake_attempts": "18",
	} {
		if awg[name] != want {
			t.Errorf("amnezia_wg.%s = %v, want %v", name, awg[name], want)
		}
	}
	if peer := firstOf(t, endpoint, "peers"); peer["persistent_keepalive_interval"] != "20-30" {
		t.Errorf("keepalive range lost: %v", peer)
	}
	content, err := buildEngineConfig(config, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	parseWithSingBox(t, content)
}

func TestPlainWireGuardHasNoAmnezia(t *testing.T) {
	config := "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nEndpoint = 1.2.3.4:443\n"
	out := buildMap(t, config)
	endpoint := firstOf(t, out, "endpoints")
	if _, ok := endpoint["amnezia_wg"]; ok {
		t.Fatalf("plain WireGuard must not get amnezia_wg: %v", endpoint)
	}
	// No Address line: the -addr flag is used.
	if addrs := endpoint["address"].([]any); len(addrs) != 1 || addrs[0] != "10.2.0.2/32" {
		t.Fatalf("address fallback wrong: %v", addrs)
	}
	peer := firstOf(t, endpoint, "peers")
	if ips := peer["allowed_ips"].([]any); len(ips) != 1 || ips[0] != "0.0.0.0/0" {
		t.Fatalf("default allowed IPs wrong: %v", ips)
	}
	if _, ok := peer["persistent_keepalive_interval"]; ok {
		t.Fatalf("keepalive must be omitted when not set: %v", peer)
	}
	if tun := firstOf(t, out, "inbounds"); tun["mtu"].(float64) != 1280 {
		t.Fatalf("-mtu fallback wrong: %v", tun["mtu"])
	}
}

func TestMTUOutOfRangeIgnored(t *testing.T) {
	for _, mtu := range []string{"100", "9000", "abc"} {
		config := strings.Replace(cliConfig, "MTU = 1320", "MTU = "+mtu, 1)
		tun := firstOf(t, buildMap(t, config), "inbounds")
		if tun["mtu"].(float64) != 1280 {
			t.Errorf("MTU %s: got %v, want the -mtu default", mtu, tun["mtu"])
		}
	}
}

func TestIPv6AndDualStack(t *testing.T) {
	config := strings.NewReplacer(
		"Address = 10.2.0.2/32", "Address = 10.2.0.2/32, 2a07:b944::2:2/128",
		"AllowedIPs = 0.0.0.0/0", "AllowedIPs = 0.0.0.0/0, ::/0",
		"Endpoint = 185.159.157.1:51820", "Endpoint = [2a07:b944::1]:51820",
	).Replace(cliConfig)
	out := buildMap(t, config)
	endpoint := firstOf(t, out, "endpoints")
	if addrs := endpoint["address"].([]any); len(addrs) != 2 || addrs[1] != "2a07:b944::2:2/128" {
		t.Fatalf("dual-stack address wrong: %v", addrs)
	}
	peer := firstOf(t, endpoint, "peers")
	if peer["address"] != "2a07:b944::1" {
		t.Fatalf("IPv6 endpoint host wrong: %v", peer["address"])
	}
	if ips := peer["allowed_ips"].([]any); len(ips) != 2 || ips[1] != "::/0" {
		t.Fatalf("IPv6 allowed IPs wrong: %v", ips)
	}
	content, _ := buildEngineConfig(config, testOptions)
	parseWithSingBox(t, content)
}

func TestLowercaseKeysAndReserved(t *testing.T) {
	config := "[interface]\nprivatekey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\njc = 5\nh1 = 100-200\n[peer]\npublickey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nendpoint = engage.cloudflareclient.com:2408\nreserved = 1, 2, 3\n"
	out := buildMap(t, config)
	endpoint := firstOf(t, out, "endpoints")
	awg := endpoint["amnezia_wg"].(map[string]any)
	if awg["jc"] != 5.0 || awg["h1"] != "100-200" {
		t.Fatalf("lowercase AWG keys lost: %v", awg)
	}
	peer := firstOf(t, endpoint, "peers")
	if peer["address"] != "engage.cloudflareclient.com" {
		t.Fatalf("domain endpoint lost: %v", peer)
	}
	if r := peer["reserved"].([]any); len(r) != 3 || r[2] != 3.0 {
		t.Fatalf("reserved wrong: %v", r)
	}
	content, _ := buildEngineConfig(config, testOptions)
	parseWithSingBox(t, content)
}

func TestBadConfigs(t *testing.T) {
	cases := map[string]string{
		"no private key": "[Interface]\n[Peer]\nPublicKey = x\nEndpoint = 1.2.3.4:1\n",
		"no peer":        "[Interface]\nPrivateKey = x\n",
		"no endpoint":    "[Interface]\nPrivateKey = x\n[Peer]\nPublicKey = y\n",
		"bad port":       "[Interface]\nPrivateKey = x\n[Peer]\nPublicKey = y\nEndpoint = 1.2.3.4:99999\n",
		"bad jc":         "[Interface]\nPrivateKey = x\nJc = many\n[Peer]\nPublicKey = y\nEndpoint = 1.2.3.4:1\n",
		"bad address":    "[Interface]\nPrivateKey = x\nAddress = nope\n[Peer]\nPublicKey = y\nEndpoint = 1.2.3.4:1\n",
		"broken json":    "{\"inbounds\": [",
	}
	for name, config := range cases {
		if _, err := buildEngineConfig(config, testOptions); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestRawJSONPassthrough(t *testing.T) {
	raw := `{"outbounds":[{"type":"vless","tag":"proxy","server":"example.com","server_port":443,"uuid":"bf000d23-0752-40b4-affe-68f7707a9661"}]}`
	content, err := buildEngineConfig("\n"+raw+"\n", testOptions)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != raw {
		t.Fatalf("raw JSON changed:\n%s", content)
	}
	parseWithSingBox(t, content)
}

func TestReadConfigStopsAtEnd(t *testing.T) {
	got := readConfig(strings.NewReader("[Interface]\nPrivateKey = a\n---END---\nignored\n"))
	if got != "[Interface]\nPrivateKey = a\n" {
		t.Fatalf("readConfig = %q", got)
	}
}

func TestTunnelDNSHijack(t *testing.T) {
	opts := testOptions
	opts.DNS = parseDNSList("1.1.1.1, 1.0.0.1, not-an-ip")
	if len(opts.DNS) != 2 {
		t.Fatalf("parseDNSList kept %v", opts.DNS)
	}
	content, err := buildEngineConfig(cliConfig, opts)
	if err != nil {
		t.Fatal(err)
	}
	parseWithSingBox(t, content)
	var out map[string]any
	if err := json.Unmarshal(content, &out); err != nil {
		t.Fatal(err)
	}
	dns := out["dns"].(map[string]any)
	if dns["final"] != tunnelDNSTag(0) {
		t.Fatalf("the tunnel DNS must answer hijacked queries: %v", dns)
	}
	servers := dns["servers"].([]any)
	if len(servers) != 3 {
		t.Fatalf("expected the local resolver and two tunnel servers: %v", servers)
	}
	first := servers[1].(map[string]any)
	if first["type"] != "udp" || first["server"] != "1.1.1.1" || first["detour"] != endpointTag {
		t.Fatalf("tunnel DNS must go through the WireGuard endpoint: %v", first)
	}
	rules, ok := out["route"].(map[string]any)["rules"].([]any)
	if !ok || len(rules) != 1 {
		t.Fatalf("expected one route rule: %v", out["route"])
	}
	rule := rules[0].(map[string]any)
	if rule["action"] != "hijack-dns" || rule["port"] != float64(53) {
		t.Fatalf("port 53 must be hijacked: %v", rule)
	}
}

func TestNoDNSFlagNoHijack(t *testing.T) {
	out := buildMap(t, cliConfig)
	if rules, ok := out["route"].(map[string]any)["rules"]; ok {
		t.Fatalf("without -dns nothing may be hijacked: %v", rules)
	}
	dns := out["dns"].(map[string]any)
	if _, ok := dns["final"]; ok || len(dns["servers"].([]any)) != 1 {
		t.Fatalf("without -dns only the local resolver may exist: %v", dns)
	}
}
