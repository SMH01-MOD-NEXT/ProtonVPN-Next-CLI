package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"ThroneCore/internal/boxmain"
	"ThroneCore/internal/xray"
)

const (
	testPrivateKey = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
	testPublicKey  = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
	testRealityKey = "Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw"
	testUUID       = "b831381d-6324-4d53-ad4f-8cda48b30811"
)

func mustOneHop(t *testing.T, text string) *proxyHop {
	t.Helper()
	result := inspectProxyText(text)
	if result.Error != "" {
		t.Fatalf("%q rejected: %s", text, result.Error)
	}
	if len(result.Hops) != 1 {
		t.Fatalf("%q gave %d hops", text, len(result.Hops))
	}
	hops, _ := parseProxyEntry(text)
	return hops[0]
}

func TestVlessLinkFormats(t *testing.T) {
	links := []string{
		// REALITY + Vision, the usual 3x-ui export.
		"vless://" + testUUID + "@vpn.example.com:443?type=tcp&security=reality&pbk=" + testRealityKey + "&fp=chrome&sni=www.microsoft.com&sid=6ba85179e30d4fc2&spx=%2F&flow=xtls-rprx-vision#Reality%20NL",
		// Encryption and header type spelled out, values in odd case.
		"vless://" + testUUID + "@1.2.3.4:8443?encryption=none&security=tls&sni=example.com&alpn=h2%2Chttp%2F1.1&fp=randomized&type=tcp&headerType=none&allowInsecure=1#tls",
		// WebSocket with early data in the path.
		"vless://" + testUUID + "@cdn.example.com:443?type=ws&security=tls&host=cdn.example.com&path=%2Fws%3Fed%3D2048&sni=cdn.example.com#ws",
		"vless://" + testUUID + "@cdn.example.com:443?type=ws&security=tls&path=/ws&ed=2048&sni=cdn.example.com",
		// gRPC, both the serviceName and the mode spellings.
		"vless://" + testUUID + "@g.example.com:443?type=grpc&serviceName=grpc-svc&mode=multi&security=tls&sni=g.example.com#grpc",
		// HTTPUpgrade.
		"vless://" + testUUID + "@h.example.com:80?type=httpupgrade&host=h.example.com&path=%2Fup&security=none",
		// XHTTP, which needs Xray.
		"vless://" + testUUID + "@x.example.com:443?type=xhttp&path=%2Fxh&mode=auto&security=reality&pbk=" + testRealityKey + "&sni=www.apple.com&fp=chrome&sid=ab#xhttp",
		// Raw instead of tcp, as newer Xray panels write it.
		"vless://" + testUUID + "@r.example.com:443?type=raw&security=reality&pbk=" + testRealityKey + "&sni=www.apple.com&sid=01&flow=xtls-rprx-vision",
		// IPv6 server, no port.
		"vless://" + testUUID + "@[2001:db8::1]?security=tls&sni=example.com",
		// Upper-case scheme and trailing whitespace.
		"VLESS://" + testUUID + "@up.example.com:443?security=tls&sni=up.example.com  ",
	}
	for _, link := range links {
		hop := mustOneHop(t, link)
		if hop.Protocol != "vless" || hop.Server == "" || hop.Port == 0 {
			t.Errorf("%q: bad hop %+v", link, hop)
		}
	}
	hop := mustOneHop(t, links[0])
	if hop.Name != "Reality NL" || hop.Port != 443 || hop.Server != "vpn.example.com" {
		t.Errorf("reality hop: %+v", hop)
	}
	if hop := mustOneHop(t, links[8]); hop.Server != "2001:db8::1" || hop.Port != 443 {
		t.Errorf("IPv6 hop: %s %d", hop.Server, hop.Port)
	}
	if hop := mustOneHop(t, links[6]); hop.Core != coreXray {
		t.Errorf("xhttp must run in Xray, got %s", hop.Core)
	}
}

func TestVmessLinks(t *testing.T) {
	v2rayN := map[string]any{
		"v": "2", "ps": "vm ws", "add": "vm.example.com", "port": "443", "id": testUUID, "aid": 0,
		"scy": "auto", "net": "ws", "type": "none", "host": "vm.example.com", "path": "/vm", "tls": "tls", "sni": "vm.example.com",
	}
	data, _ := json.Marshal(v2rayN)
	links := []string{
		"vmess://" + base64.StdEncoding.EncodeToString(data),
		"vmess://" + base64.RawURLEncoding.EncodeToString(data) + "#extra",
		"vmess://" + testUUID + "@vm.example.com:8080?type=tcp&headerType=http&host=a.com&path=%2F&encryption=aes-128-gcm#url",
	}
	for _, link := range links {
		hop := mustOneHop(t, link)
		if hop.Protocol != "vmess" || hop.Server != "vm.example.com" {
			t.Errorf("%q: %+v", link, hop)
		}
	}
	if hop := mustOneHop(t, links[0]); hop.Name != "vm ws" || hop.Port != 443 {
		t.Errorf("v2rayN fields: %+v", hop)
	}
}

func TestWireGuardLinksAndConf(t *testing.T) {
	link := "wireguard://" + strings.ReplaceAll(testPrivateKey, "+", "%2B") + "@wg.example.com:51820?publickey=" + testPublicKey + "&address=10.0.0.2/32,fd00::2/128&mtu=1380&reserved=1,2,3#WG"
	hop := mustOneHop(t, link)
	if hop.Protocol != "wireguard" || !hop.Endpoint || hop.Port != 51820 || hop.Name != "WG" {
		t.Errorf("wg link: %+v", hop)
	}
	awgLink := "awg://wg.example.com:443?private_key=" + testPrivateKey + "&peer_public_key=" + testPublicKey + "&ip=10.8.0.2&jc=4&jmin=40&jmax=70&s1=0&s2=0&h1=1&h2=2&h3=3&h4=4"
	if hop := mustOneHop(t, awgLink); hop.Protocol != "amneziawg" || hop.Box["amnezia_wg"] == nil {
		t.Errorf("awg link: %+v", hop)
	}
	conf := `# name: Home AWG
[Interface]
PrivateKey = ` + testPrivateKey + `
Address = 10.8.0.2/32, fd42::2/128
DNS = 1.1.1.1
MTU = 1280
Jc = 4
Jmin = 40
Jmax = 70
S1 = 15
S2 = 20
H1 = 1234
H2 = 5678
H3 = 9012
H4 = 3456

[Peer]
PublicKey = ` + testPublicKey + `
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = [2001:db8::5]:51820
PersistentKeepalive = 25
`
	hop = mustOneHop(t, conf)
	if hop.Protocol != "amneziawg" || hop.Name != "Home AWG" || hop.Server != "2001:db8::5" || hop.Port != 51820 {
		t.Errorf("awg conf: %+v", hop)
	}
	bad := strings.Replace(conf, "Endpoint = [2001:db8::5]:51820\n", "", 1)
	if result := inspectProxyText(bad); !strings.Contains(result.Error, "Endpoint") {
		t.Errorf("missing endpoint not reported: %q", result.Error)
	}
}

func warpKey(t *testing.T) string {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func TestMasque(t *testing.T) {
	key := warpKey(t)
	link := "masque://" + strings.NewReplacer("+", "-", "/", "_").Replace(strings.TrimRight(key, "=")) + "@warp?transport=h2&mtu=1280#WARP"
	hop := mustOneHop(t, link)
	if hop.Server != masqueWarpEndpoint || hop.Port != 443 || hop.Box["http_version"] != 2 || hop.Box["private_key"] != key {
		t.Errorf("masque link: %+v", hop.Box)
	}
	clash := "proxies:\n  - name: warp-masque\n    type: masque\n    server: 162.159.198.1\n    port: 443\n    private-key: " + key + "\n    ip: 172.16.0.2\n    mtu: 1280\n"
	if hop := mustOneHop(t, clash); hop.Protocol != "masque" || hop.Name != "warp-masque" {
		t.Errorf("masque clash: %+v", hop)
	}
	if result := inspectProxyText("masque://@warp"); result.Error == "" {
		t.Error("a MASQUE link without a key was accepted")
	}
}

func TestClashYAML(t *testing.T) {
	text := `proxies:
  - name: "vless-reality"
    type: vless
    server: r.example.com
    port: 443
    uuid: ` + testUUID + `
    network: tcp
    tls: true
    flow: xtls-rprx-vision
    servername: www.apple.com
    client-fingerprint: chrome
    reality-opts:
      public-key: ` + testRealityKey + `
      short-id: ab
  - name: vmess-ws
    type: vmess
    server: v.example.com
    port: 443
    uuid: ` + testUUID + `
    alterId: 0
    cipher: auto
    network: ws
    tls: true
    ws-opts:
      path: /ws
      headers:
        Host: v.example.com
  - name: wg
    type: wireguard
    server: wg.example.com
    port: 51820
    ip: 10.0.0.2
    private-key: ` + testPrivateKey + `
    public-key: ` + testPublicKey + `
    amnezia-wg-option:
      jc: 4
      jmin: 40
      jmax: 70
`
	result := inspectProxyText(text)
	if result.Error != "" || len(result.Hops) != 3 {
		t.Fatalf("clash: %+v", result)
	}
	want := []string{"vless", "vmess", "amneziawg"}
	for i, hop := range result.Hops {
		if hop.Protocol != want[i] || !strings.Contains(hop.Source, "proxies:") {
			t.Errorf("clash hop %d: %+v", i, hop)
		}
	}
	if result := inspectProxyText("proxies:\n  - {name: s, type: ss, server: a.com, port: 1, cipher: aes-128-gcm, password: x}\n"); !strings.Contains(result.Error, "not supported") {
		t.Errorf("ss accepted: %+v", result)
	}
}

func TestJSONAndRejects(t *testing.T) {
	object := `{"type":"vless","tag":"x","server":"j.example.com","server_port":443,"uuid":"` + testUUID + `","tls":{"enabled":true,"server_name":"j.example.com"}}`
	if hop := mustOneHop(t, object); hop.Server != "j.example.com" || hop.Box["tag"] != nil {
		t.Errorf("json hop: %+v", hop)
	}
	for _, text := range []string{"ss://YWVzLTEyOC1nY206eA@a.com:1", "trojan://x@a.com:443", "not a link", ""} {
		if result := inspectProxyText(text); result.Error == "" {
			t.Errorf("%q accepted", text)
		}
	}
	// A subscription body: base64 of links, one per line.
	body := base64.StdEncoding.EncodeToString([]byte("vless://" + testUUID + "@a.example.com:443?security=tls\nvless://" + testUUID + "@b.example.com:443?security=tls\n"))
	if result := inspectProxyText(body); len(result.Hops) != 2 {
		t.Errorf("subscription body: %+v", result)
	}
}

func chainTunnelConfig(hops ...string) string {
	var b strings.Builder
	b.WriteString("[Interface]\nPrivateKey = " + testPrivateKey + "\nAddress = 10.2.0.2/32\nJc = 4\nJmin = 40\nJmax = 70\n\n[Peer]\nPublicKey = " + testPublicKey + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 185.159.157.1:51820\n\n[ProxyChain]\n")
	for _, hop := range hops {
		b.WriteString("Hop = " + base64.StdEncoding.EncodeToString([]byte(hop)) + "\n")
	}
	b.WriteString("Override = x.example.com=203.0.113.7\nOverride = wg.example.com=203.0.113.8,2001:db8::8\n")
	return b.String()
}

func TestChainConfig(t *testing.T) {
	xhttp := "vless://" + testUUID + "@x.example.com:443?type=xhttp&path=%2Fxh&security=reality&pbk=" + testRealityKey + "&sni=www.apple.com&sid=ab#xhttp"
	wg := "wireguard://" + strings.ReplaceAll(testPrivateKey, "+", "%2B") + "@wg.example.com:51820?publickey=" + testPublicKey + "&address=10.0.0.2/32"
	vmess := "vmess://" + testUUID + "@v.example.com:443?type=ws&path=%2Fws&security=tls&sni=v.example.com"
	opts := engineOptions{InterfaceName: "pvpn0", Address: "10.2.0.2/32", MTU: 1280}

	setup, err := buildEngineSetup(chainTunnelConfig(vmess, xhttp, wg), opts)
	if err != nil {
		t.Fatal(err)
	}
	if setup.Xray == "" {
		t.Fatal("an XHTTP hop needs an Xray config")
	}
	if err := boxmain.Check(setup.Box); err != nil {
		t.Fatalf("sing-box rejects the chain: %v\n%s", err, setup.Box)
	}
	if err := xray.CheckXrayConfig(setup.Xray); err != nil {
		t.Fatalf("Xray rejects the chain: %v\n%s", err, setup.Xray)
	}
	var box struct {
		Endpoints []map[string]any `json:"endpoints"`
		Outbounds []map[string]any `json:"outbounds"`
		Inbounds  []map[string]any `json:"inbounds"`
		Route     struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	_ = json.Unmarshal(setup.Box, &box)
	proton := box.Endpoints[0]
	if proton["detour"] != "proxy-1" || proton["amnezia_wg"] != nil {
		t.Errorf("Proton endpoint: detour %v, amnezia %v", proton["detour"], proton["amnezia_wg"])
	}
	tags := map[string]map[string]any{}
	for _, o := range append(box.Outbounds, box.Endpoints...) {
		tags[o["tag"].(string)] = o
	}
	if tags["proxy-1"]["type"] != "vmess" || tags["proxy-1"]["detour"] != "proxy-2" {
		t.Errorf("proxy-1: %v", tags["proxy-1"])
	}
	if tags["proxy-2"]["type"] != "socks" {
		t.Errorf("proxy-2 must be the Xray bridge: %v", tags["proxy-2"])
	}
	last := tags["proxy-3"]
	if last["type"] != "wireguard" || last["detour"] != nil {
		t.Errorf("proxy-3: %v", last)
	}
	if peer := last["peers"].([]any)[0].(map[string]any); peer["address"] != "203.0.113.8" {
		t.Errorf("override not applied to the WireGuard hop: %v", peer["address"])
	}
	if rule := box.Route.Rules[0]; rule["outbound"] != "proxy-3" {
		t.Errorf("the bridge rule must come first: %v", box.Route.Rules)
	}
	if !strings.Contains(setup.Xray, `"dialerProxy":"x-bridge-proxy-3"`) || !strings.Contains(setup.Xray, `"address":"203.0.113.7"`) || !strings.Contains(setup.Xray, `"serverName":"www.apple.com"`) {
		t.Errorf("Xray config: %s", setup.Xray)
	}

	// sing-box only, no Xray.
	setup, err = buildEngineSetup(chainTunnelConfig(vmess, wg), opts)
	if err != nil || setup.Xray != "" {
		t.Fatalf("sing-box chain: %v %q", err, setup.Xray)
	}
	if err := boxmain.Check(setup.Box); err != nil {
		t.Fatalf("sing-box rejects the chain: %v", err)
	}

	if _, err := buildEngineSetup(chainTunnelConfig(wg, wg, wg, wg, wg), opts); err == nil {
		t.Error("five hops accepted")
	}
	if _, err := buildEngineSetup(chainTunnelConfig("trojan://x@a.com:1"), opts); err == nil || !strings.Contains(err.Error(), "hop 1") {
		t.Errorf("bad hop error: %v", err)
	}
}

func TestChainEndpointKeepsAmneziaWGWhenAsked(t *testing.T) {
	vmess := "vmess://" + testUUID + "@v.example.com:443?type=ws&path=%2Fws&security=tls&sni=v.example.com"
	opts := engineOptions{InterfaceName: "pvpn0", Address: "10.2.0.2/32", MTU: 1280}

	setup, err := buildEngineSetup(chainTunnelConfig(vmess)+"EndpointObfuscation = true\n", opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := boxmain.Check(setup.Box); err != nil {
		t.Fatalf("sing-box rejects the chain: %v\n%s", err, setup.Box)
	}
	var box struct {
		Endpoints []map[string]any `json:"endpoints"`
	}
	if err := json.Unmarshal(setup.Box, &box); err != nil {
		t.Fatal(err)
	}
	proton := box.Endpoints[0]
	awg, _ := proton["amnezia_wg"].(map[string]any)
	if proton["detour"] != "proxy-1" || awg["jc"] != 4.0 {
		t.Errorf("Proton endpoint: detour %v, amnezia %v", proton["detour"], proton["amnezia_wg"])
	}
}
