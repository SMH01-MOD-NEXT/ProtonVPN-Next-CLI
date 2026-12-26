package main

// VMess, WireGuard/AmneziaWG, MASQUE, Clash YAML and JSON imports for the
// proxy chain, after Throne's vmess.cpp, wireguard.cpp, masque.cpp, clash.cpp
// and SubscriptionParser.cpp.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	yaml "gopkg.in/yaml.v2"
)

const (
	masqueWarpEndpoint = "162.159.198.2"
	masqueWarpAddress  = "172.16.0.2/32"
	warpDefaultAddress = "172.16.0.2/32"
)

// anyString renders a JSON or YAML scalar as text.
func anyString(v any) string {
	switch value := v.(type) {
	case nil:
		return ""
	case string:
		return value
	case float64:
		return strconv.FormatFloat(value, 'f', -1, 64)
	case int:
		return strconv.Itoa(value)
	case int64:
		return strconv.FormatInt(value, 10)
	case uint64:
		return strconv.FormatUint(value, 10)
	case bool:
		return strconv.FormatBool(value)
	case json.Number:
		return value.String()
	}
	return fmt.Sprint(v)
}

func anyInt(v any) int {
	n, _ := strconv.Atoi(strings.TrimSpace(anyString(v)))
	return n
}

func anyBool(v any) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	return truthy(anyString(v))
}

func anyStrings(v any) []string {
	switch value := v.(type) {
	case []any:
		var out []string
		for _, item := range value {
			if s := strings.TrimSpace(anyString(item)); s != "" {
				out = append(out, s)
			}
		}
		return out
	case nil:
		return nil
	}
	return splitTrim(anyString(v), ",")
}

func anyMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

// ---- VMess ----

var vmessSecurities = map[string]bool{"auto": true, "none": true, "zero": true, "aes-128-gcm": true, "chacha20-poly1305": true, "aes-128-ctr": true}

func parseVmessLink(raw string) (*proxyHop, error) {
	body := strings.TrimSpace(raw[len("vmess://"):])
	if strings.Contains(body, "@") {
		l, err := parseShareLink(raw)
		if err != nil {
			return nil, err
		}
		return buildVmess(l, raw)
	}
	// V2RayN: base64 JSON, sometimes with a #name after it.
	if i := strings.IndexByte(body, '#'); i >= 0 {
		body = body[:i]
	}
	data, err := decodeBase64Loose(pctDecode(body))
	if err != nil {
		return nil, errors.New("the VMess link is neither a URL nor base64 JSON")
	}
	var v map[string]any
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, fmt.Errorf("the VMess link's JSON is not valid: %v", err)
	}
	l := &shareLink{Scheme: "vmess", User: strings.TrimSpace(anyString(v["id"])), Host: aceHost(anyString(v["add"])), Fragment: strings.TrimSpace(anyString(v["ps"]))}
	if port := anyInt(v["port"]); port > 0 {
		l.Port, l.HasPort = port, true
	}
	add := func(key, value string) {
		if value != "" {
			l.query = append(l.query, queryItem{key, value})
		}
	}
	network := strings.ToLower(strings.TrimSpace(anyString(v["net"])))
	headerType := strings.ToLower(strings.TrimSpace(anyString(v["type"])))
	switch network {
	case "h2":
		network = "http"
	case "raw", "tcp", "":
		if headerType == "http" {
			add("headerType", "http")
		}
		network = "tcp"
	}
	add("type", network)
	add("host", anyString(v["host"]))
	if network == "grpc" {
		add("serviceName", anyString(v["path"]))
	} else {
		path := anyString(v["path"])
		if network == "http" {
			path = strings.Split(path, ",")[0]
		}
		add("path", path)
	}
	add("encryption", anyString(v["scy"]))
	add("alterId", anyString(v["aid"]))
	switch tls := strings.ToLower(strings.TrimSpace(anyString(v["tls"]))); tls {
	case "", "none":
		add("security", "none")
	case "tls", "reality":
		add("security", tls)
	default:
		return nil, errors.New("unsupported TLS mode; a VMess link can use only tls, reality or none")
	}
	for _, key := range []string{"sni", "alpn", "fp", "pbk", "sid", "spx"} {
		add(key, anyString(v[key]))
	}
	for _, key := range []string{"insecure", "allowInsecure"} {
		if v[key] != nil {
			add("allowInsecure", anyString(v[key]))
		}
	}
	return buildVmess(l, raw)
}

func buildVmess(l *shareLink, source string) (*proxyHop, error) {
	uuid := strings.TrimSpace(l.User)
	if uuid == "" {
		return nil, errors.New("the VMess link has no user ID")
	}
	if l.Host == "" {
		return nil, errors.New("the link has no server address")
	}
	hop := &proxyHop{Name: l.Fragment, Protocol: "vmess", Server: l.Host, Port: l.portOr(443), Core: coreSingBox, Source: source}
	if strings.EqualFold(l.get("security"), "reality") && l.get("pqv") != "" {
		return nil, errors.New("sing-box REALITY cannot verify the ML-DSA-65 signature (pqv)")
	}
	for _, key := range []string{"fm", "finalmask", "vcn"} {
		if l.has(key) {
			hop.warn("%s is used only by Xray VLESS, so it was ignored for VMess.", key)
		}
	}
	switch n := normalizeXrayNetwork(l.get("type")); n {
	case "xhttp", "kcp", "xdrive":
		return nil, fmt.Errorf("VMess over %s is not supported; only VLESS can use it", n)
	}
	security := strings.ToLower(strings.TrimSpace(l.get("encryption")))
	if security == "" {
		security = "auto"
	}
	if !vmessSecurities[security] {
		hop.warn("Unknown VMess security %q, so auto was used.", security)
		security = "auto"
	}
	out := map[string]any{"type": "vmess", "server": hop.Server, "server_port": hop.Port, "uuid": uuid, "security": security}
	if aid, err := strconv.Atoi(strings.TrimSpace(l.get("alterId"))); err == nil && aid > 0 {
		out["alter_id"] = aid
	}
	if truthy(l.get("globalPadding")) {
		out["global_padding"] = true
	}
	if truthy(l.get("authenticatedLength")) {
		out["authenticated_length"] = true
	}
	if enc := strings.TrimSpace(l.get("packetEncoding")); enc == "xudp" || enc == "packetaddr" {
		out["packet_encoding"] = enc
	}
	transport, err := singTransportFromLink(l, hop)
	if err != nil {
		return nil, err
	}
	if transport != nil {
		out["transport"] = transport
	}
	tls, err := singTLSFromLink(l, hop)
	if err != nil {
		return nil, err
	}
	if tls != nil {
		out["tls"] = tls
	}
	if mux := multiplexFromLink(l); mux != nil {
		out["multiplex"] = mux
	}
	hop.Box = out
	return hop, nil
}

// ---- WireGuard / AmneziaWG ----

type wgSpec struct {
	Name         string
	PrivateKey   string
	Addresses    []string
	MTU          int
	PeerHost     string
	PeerPort     int
	PublicKey    string
	PreSharedKey string
	Keepalive    string
	Reserved     []int
	AWG          map[string]string
	AWGExtra     map[string]any
	Warnings     []string
}

func normalizeAddress(text string) (string, error) {
	text = strings.TrimSpace(text)
	if !strings.Contains(text, "/") {
		addr, err := netip.ParseAddr(text)
		if err != nil {
			return "", fmt.Errorf("%q is not an IP address", text)
		}
		return netip.PrefixFrom(addr, addr.BitLen()).String(), nil
	}
	prefix, err := netip.ParsePrefix(text)
	if err != nil {
		return "", fmt.Errorf("%q is not an address with a prefix length", text)
	}
	return prefix.String(), nil
}

// parseReserved reads "1,2,3" or the base64 of three bytes.
func parseReserved(text string) ([]int, error) {
	text = strings.Trim(strings.TrimSpace(text), "[]")
	if text == "" {
		return nil, nil
	}
	if parts := splitTrim(text, ","); len(parts) == 3 {
		var out []int
		for _, part := range parts {
			n, err := strconv.Atoi(part)
			if err != nil || n < 0 || n > 255 {
				out = nil
				break
			}
			out = append(out, n)
		}
		if out != nil {
			return out, nil
		}
	}
	if data, err := decodeBase64Loose(text); err == nil && len(data) == 3 {
		return []int{int(data[0]), int(data[1]), int(data[2])}, nil
	}
	return nil, fmt.Errorf("reserved must be three bytes such as 1,2,3, got %q", text)
}

// awgExtraKeys are the AmneziaWG 2 settings beyond the classic ones.
var awgExtraKeys = map[string]string{
	"headerprotectionkey": "header_protection_key", "contentpaddingaddition": "content_padding_addition",
	"rekeyaftertime": "rekey_after_time", "rekeytimeout": "rekey_timeout", "rejectaftertime": "reject_after_time",
	"keepalivetimeout": "keepalive_timeout", "maxhandshakeattempts": "max_handshake_attempts",
	"randomtrailers": "random_trailers", "disablecookies": "disable_cookies",
}

// setAWG records an AmneziaWG value; key is lower case without '_' or '-'.
func (s *wgSpec) setAWG(key, value string) bool {
	if isAWGKey(key) {
		if s.AWG == nil {
			s.AWG = map[string]string{}
		}
		s.AWG[key] = strings.TrimSpace(value)
		return true
	}
	jsonKey, option, ok := awgExtraOption(key, value)
	if !ok {
		return false
	}
	if s.AWGExtra == nil {
		s.AWGExtra = map[string]any{}
	}
	s.AWGExtra[jsonKey] = option
	return true
}

// awgExtraOption converts an AmneziaWG 2 setting to its amnezia_wg option.
func awgExtraOption(key, value string) (string, any, bool) {
	jsonKey, ok := awgExtraKeys[key]
	if !ok {
		return "", nil, false
	}
	switch jsonKey {
	case "random_trailers", "disable_cookies":
		return jsonKey, truthy(value), true
	}
	return jsonKey, strings.TrimSpace(value), true
}

// withAWGExtra adds the AmneziaWG 2 options to the classic ones.
func withAWGExtra(options, extra map[string]any) map[string]any {
	if len(extra) == 0 {
		return options
	}
	if options == nil {
		options = map[string]any{}
	}
	for key, value := range extra {
		options[key] = value
	}
	return options
}

func (s *wgSpec) hop(source string) (*proxyHop, error) {
	if s.PrivateKey == "" {
		return nil, errors.New("the WireGuard configuration has no private key")
	}
	if s.PublicKey == "" {
		return nil, errors.New("the WireGuard peer has no public key")
	}
	if s.PeerHost == "" {
		return nil, errors.New("the WireGuard peer has no endpoint such as vpn.example.com:51820")
	}
	if s.PeerPort <= 0 {
		s.PeerPort = 51820
	}
	if len(s.Addresses) == 0 {
		return nil, errors.New("the WireGuard configuration has no Address")
	}
	var addresses []string
	for _, a := range s.Addresses {
		normalized, err := normalizeAddress(a)
		if err != nil {
			return nil, fmt.Errorf("Address: %v", err)
		}
		addresses = append(addresses, normalized)
	}
	peer := map[string]any{
		"address":     s.PeerHost,
		"port":        s.PeerPort,
		"public_key":  s.PublicKey,
		"allowed_ips": []string{"0.0.0.0/0", "::/0"},
	}
	if s.PreSharedKey != "" {
		peer["pre_shared_key"] = s.PreSharedKey
	}
	if s.Keepalive != "" && s.Keepalive != "0" {
		if n, err := strconv.Atoi(s.Keepalive); err == nil {
			peer["persistent_keepalive_interval"] = n
		} else {
			peer["persistent_keepalive_interval"] = s.Keepalive
		}
	}
	if len(s.Reserved) > 0 {
		peer["reserved"] = s.Reserved
	}
	endpoint := map[string]any{"type": "wireguard", "address": addresses, "private_key": s.PrivateKey, "peers": []any{peer}}
	if s.MTU > 0 {
		endpoint["mtu"] = s.MTU
	}
	protocol := "wireguard"
	amnezia, err := amneziaOptions(s.AWG)
	if err != nil {
		return nil, err
	}
	amnezia = withAWGExtra(amnezia, s.AWGExtra)
	if amnezia != nil {
		endpoint["amnezia_wg"] = amnezia
		protocol = "amneziawg"
	}
	return &proxyHop{
		Name: s.Name, Protocol: protocol, Server: s.PeerHost, Port: s.PeerPort, Core: coreSingBox,
		Endpoint: true, Box: endpoint, Source: source, Warnings: s.Warnings,
	}, nil
}

// splitEndpoint splits host:port and [v6]:port; the port defaults to 51820.
func splitEndpoint(text string, fallback int) (string, int) {
	text = strings.TrimSpace(text)
	host, port := text, fallback
	if i := strings.LastIndexByte(text, ':'); i >= 0 && (strings.HasPrefix(text, "[") || strings.Count(text, ":") == 1) {
		host = text[:i]
		if n, err := strconv.Atoi(text[i+1:]); err == nil && n > 0 && n <= 65535 {
			port = n
		}
	}
	return aceHost(strings.Trim(host, "[]")), port
}

func normalizeKeyName(key string) string {
	return strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(strings.TrimSpace(key)))
}

func isWireGuardConf(text string) bool {
	lower := strings.ToLower(text)
	return strings.Contains(lower, "[interface]") && strings.Contains(lower, "[peer]")
}

var genericNames = map[string]bool{"peer": true, "server": true, "wireguard": true, "configuration": true, "config": true, "interface": true, "client": true, "wg": true}

func looksLikeName(text string) bool {
	text = strings.TrimSpace(text)
	return text != "" && len(text) <= 64 && !strings.Contains(text, "=") && !genericNames[strings.ToLower(text)]
}

var wgIgnoredKeys = map[string]bool{"dns": true, "listenport": true, "table": true, "fwmark": true, "saveconfig": true, "preup": true, "postup": true, "predown": true, "postdown": true, "allowedips": true}

// parseWireGuardConf reads a wg-quick or AmneziaWG .conf (wireguard.cpp:525).
func parseWireGuardConf(text, overrideName string) (*proxyHop, error) {
	type peerConf struct {
		host, publicKey, psk, keepalive string
		port                            int
		reserved                        []int
	}
	spec := &wgSpec{}
	var peers []*peerConf
	section := ""
	commentName, lastComment := "", ""
	for _, rawLine := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			comment := strings.TrimSpace(strings.TrimLeft(line, "#;"))
			lowerComment := strings.ToLower(comment)
			for _, prefix := range []string{"name:", "remarks:", "name =", "name="} {
				if strings.HasPrefix(lowerComment, prefix) && commentName == "" {
					commentName = strings.TrimSpace(comment[len(prefix):])
				}
			}
			lastComment = comment
			continue
		}
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			if section == "peer" {
				peers = append(peers, &peerConf{})
				if commentName == "" && looksLikeName(lastComment) {
					commentName = lastComment
				}
			}
			lastComment = ""
			continue
		}
		lastComment = ""
		keyText, value, found := strings.Cut(line, "=")
		if !found {
			spec.Warnings = append(spec.Warnings, fmt.Sprintf("Line %q is not key = value, ignored.", line))
			continue
		}
		key := normalizeKeyName(keyText)
		value = strings.TrimSpace(value)
		peerKey := key == "publickey" || key == "presharedkey" || key == "psk" || key == "endpoint" || key == "persistentkeepalive" || key == "reserved"
		if peerKey {
			if len(peers) == 0 {
				peers = append(peers, &peerConf{})
			}
			p := peers[len(peers)-1]
			switch key {
			case "publickey":
				p.publicKey = value
			case "presharedkey", "psk":
				p.psk = value
			case "persistentkeepalive":
				p.keepalive = value
			case "endpoint":
				p.host, p.port = splitEndpoint(value, 51820)
			case "reserved":
				reserved, err := parseReserved(value)
				if err != nil {
					return nil, err
				}
				p.reserved = reserved
			}
			continue
		}
		switch {
		case key == "privatekey":
			spec.PrivateKey = value
		case key == "address":
			for _, a := range strings.Split(strings.ReplaceAll(value, " ", ""), ",") {
				if a != "" {
					spec.Addresses = append(spec.Addresses, a)
				}
			}
		case key == "mtu":
			mtu, err := strconv.Atoi(value)
			if err != nil || mtu < minMTU || mtu > maxMTU {
				return nil, fmt.Errorf("MTU must be a number from %d to %d, got %q", minMTU, maxMTU, value)
			}
			spec.MTU = mtu
		case spec.setAWG(key, value):
		case wgIgnoredKeys[key]:
		default:
			spec.Warnings = append(spec.Warnings, fmt.Sprintf("Unknown setting %q, ignored.", strings.TrimSpace(keyText)))
		}
	}
	if spec.PrivateKey == "" {
		return nil, errors.New("the [Interface] section has no PrivateKey")
	}
	if len(peers) == 0 {
		return nil, errors.New("the configuration has no [Peer] section")
	}
	chosen := peers[len(peers)-1]
	for _, p := range peers {
		if p.publicKey != "" && p.host != "" {
			chosen = p
			break
		}
	}
	if len(peers) > 1 {
		spec.Warnings = append(spec.Warnings, "The configuration has several peers; only the first complete one is used.")
	}
	if chosen.publicKey == "" {
		return nil, errors.New("the [Peer] section has no PublicKey")
	}
	if chosen.host == "" {
		return nil, errors.New("the [Peer] section has no Endpoint such as vpn.example.com:51820")
	}
	spec.PeerHost, spec.PeerPort, spec.PublicKey, spec.PreSharedKey = chosen.host, chosen.port, chosen.publicKey, chosen.psk
	spec.Keepalive, spec.Reserved = chosen.keepalive, chosen.reserved
	spec.Name = overrideName
	if spec.Name == "" {
		spec.Name = commentName
	}
	return spec.hop(text)
}

// parseWireGuardLink reads wg://, wireguard://, awg://, amneziawg:// and warp://.
func parseWireGuardLink(l *shareLink, source string) (*proxyHop, error) {
	warp := l.Scheme == "warp"
	spec := &wgSpec{Name: l.Fragment, PeerHost: l.Host, PeerPort: l.portOr(51820)}
	if key, ok := l.first("private_key", "privatekey", "privateKey", "pk"); ok {
		spec.PrivateKey = strings.TrimSpace(key)
	} else if !warp {
		spec.PrivateKey = strings.TrimSpace(l.User)
	}
	if spec.PrivateKey == "" {
		return nil, errors.New("the link has no WireGuard private key")
	}
	if key, ok := l.first("public_key", "publickey", "publicKey", "peer_public_key", "peer_pk", "peerpk", "peerpublickey", "pub", "peerpub"); ok {
		spec.PublicKey = strings.TrimSpace(key)
	}
	if key, ok := l.first("pre_shared_key", "preshared_key", "presharedkey", "presharedKey", "psk"); ok {
		spec.PreSharedKey = strings.TrimSpace(key)
	}
	if l.has("reserved") {
		reserved, err := parseReserved(l.get("reserved"))
		if err != nil {
			return nil, err
		}
		spec.Reserved = reserved
	}
	if v, ok := l.first("persistent_keepalive_interval", "persistent_keepalive", "keepalive"); ok {
		spec.Keepalive = strings.TrimSpace(v)
	}
	if v, ok := l.first("local_address", "address", "ip", "localaddress"); ok {
		if l.has("local_address") {
			v = strings.ReplaceAll(v, "-", ",")
		}
		spec.Addresses = splitTrim(v, ",")
	}
	if len(spec.Addresses) == 0 && warp {
		spec.Addresses = []string{warpDefaultAddress}
	}
	if v := strings.TrimSpace(l.get("mtu")); v != "" {
		mtu, err := strconv.Atoi(v)
		if err != nil || mtu < minMTU || mtu > maxMTU {
			return nil, fmt.Errorf("mtu must be a number from %d to %d, got %q", minMTU, maxMTU, v)
		}
		spec.MTU = mtu
	} else if warp {
		spec.MTU = 1280
	}
	for _, item := range l.query {
		key := normalizeKeyName(item.key)
		switch key {
		case "enableamnezia", "allowedips":
			continue
		}
		spec.setAWG(key, item.value)
	}
	return spec.hop(source)
}

// ---- MASQUE ----

var pemLine = regexp.MustCompile(`-----[A-Z ]+-----`)

// masqueLinkKey normalizes a WARP key: no PEM armour or whitespace, the
// standard base64 alphabet, padded.
func masqueLinkKey(key string) string {
	key = pemLine.ReplaceAllString(key, "")
	key = strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\n', '\r', '\t':
			return -1
		case '-':
			return '+'
		case '_':
			return '/'
		}
		return r
	}, key)
	key = strings.TrimRight(key, "=")
	if key == "" {
		return key
	}
	for len(key)%4 != 0 {
		key += "="
	}
	return key
}

type masqueSpec struct {
	Name, PrivateKey, PeerKey, Server, SNI string
	Port                                   int
	Addresses, Pins                        []string
	MTU, HTTPVersion                       int
	NoFallback, Insecure                   bool
	Warnings                               []string
}

func (s *masqueSpec) hop(source string) (*proxyHop, error) {
	if s.PrivateKey == "" {
		return nil, errors.New("the MASQUE configuration has no WARP device key")
	}
	if s.Server == "" {
		s.Server = masqueWarpEndpoint
	}
	if s.Port <= 0 {
		s.Port = 443
	}
	if len(s.Addresses) == 0 {
		s.Addresses = []string{masqueWarpAddress}
	}
	var addresses []string
	for _, a := range s.Addresses {
		normalized, err := normalizeAddress(a)
		if err != nil {
			return nil, fmt.Errorf("address: %v", err)
		}
		addresses = append(addresses, normalized)
	}
	tls := map[string]any{"enabled": true}
	if s.SNI != "" {
		tls["server_name"] = s.SNI
	}
	if s.Insecure {
		tls["insecure"] = true
	}
	if s.PeerKey == "" && len(s.Pins) > 0 {
		tls["certificate_public_key_sha256"] = s.Pins
	}
	endpoint := map[string]any{
		"type": "masque", "server": s.Server, "server_port": s.Port,
		"private_key": s.PrivateKey, "address": addresses, "tls": tls,
	}
	if s.PeerKey != "" {
		endpoint["peer_public_key"] = s.PeerKey
	}
	if s.MTU > 0 {
		endpoint["mtu"] = s.MTU
	}
	if s.HTTPVersion != 0 {
		endpoint["http_version"] = s.HTTPVersion
	}
	if s.NoFallback {
		endpoint["disable_version_fallback"] = true
	}
	return &proxyHop{
		Name: s.Name, Protocol: "masque", Server: s.Server, Port: s.Port, Core: coreSingBox,
		Endpoint: true, Box: endpoint, Source: source, Warnings: s.Warnings,
	}, nil
}

func (s *masqueSpec) carrier(value string) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "h2", "http2", "2":
		s.HTTPVersion = 2
	case "h3", "http3", "3", "quic":
		s.HTTPVersion, s.NoFallback = 3, true
	}
}

// parseMasqueLink reads masque:// (masque.cpp:96). Parameter names match
// case-insensitively with '_' and '-' ignored.
func parseMasqueLink(raw string) (*proxyHop, error) {
	l, err := parseShareLink(raw)
	if err != nil {
		return nil, err
	}
	params := map[string]string{}
	for _, item := range l.query {
		key := normalizeKeyName(item.key)
		if _, seen := params[key]; !seen {
			params[key] = item.value
		}
	}
	get := func(keys ...string) (string, bool) {
		for _, key := range keys {
			if v, ok := params[key]; ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v), true
			}
		}
		return "", false
	}
	spec := &masqueSpec{Name: l.Fragment, Server: l.Host, Port: l.portOr(443)}
	key, ok := get("privatekey", "key")
	if !ok {
		key = strings.TrimSpace(l.User)
	}
	if key == "" {
		if headers, ok := get("headers"); ok && strings.Contains(strings.ToLower(headers), "authorization") {
			return nil, errors.New("this MASQUE link signs in to a generic server with a header; only WARP device keys are supported")
		}
		return nil, errors.New("the link has no WARP device key; put it before '@' or in privatekey")
	}
	spec.PrivateKey = masqueLinkKey(key)
	if v, ok := get("publickey", "peer", "peerpublickey", "endpointpublickey"); ok {
		spec.PeerKey = masqueLinkKey(v)
	}
	if v, ok := get("endpoint", "endpoint6"); ok {
		spec.Server, spec.Port = splitEndpoint(v, 443)
	} else if _, err := netip.ParseAddr(spec.Server); err != nil && !strings.Contains(spec.Server, ".") {
		// masque://key@warp and similar names mean the WARP edge.
		spec.Server, spec.Port = masqueWarpEndpoint, 443
	}
	for _, keys := range [][]string{{"address", "addr", "ip", "ipv4", "localaddress"}, {"addr6", "ipv6addr", "ipv6"}} {
		if v, ok := get(keys...); ok {
			spec.Addresses = append(spec.Addresses, splitTrim(v, ",")...)
		}
	}
	if v, ok := get("mtu"); ok {
		mtu, err := strconv.Atoi(v)
		if err != nil || mtu < minMTU || mtu > 65535 {
			return nil, fmt.Errorf("mtu must be a number from %d, got %q", minMTU, v)
		}
		spec.MTU = mtu
	}
	if v, ok := get("transport", "vhttp", "alpn"); ok {
		spec.carrier(v)
	} else if v, ok := get("h2"); ok && truthy(v) {
		spec.carrier("h2")
	}
	if v, ok := get("sni", "masquesni", "servername"); ok {
		spec.SNI = aceHost(v)
	}
	if v, ok := get("masqueinsecure", "insecure", "allowinsecure"); ok {
		spec.Insecure = truthy(v)
	}
	if v, ok := get("pin", "pinnedpeerpublickeysha256", "certificatepublickeysha256"); ok {
		spec.Pins = splitTrim(v, ",")
	}
	for _, k := range []string{"keepalive", "keepaliveperiod", "udpkeepaliveperiod", "wnoise", "headers", "path", "host"} {
		if _, ok := get(k); ok {
			spec.Warnings = append(spec.Warnings, fmt.Sprintf("%s is not used for a WARP MASQUE endpoint, ignored.", k))
		}
	}
	return spec.hop(raw)
}

// ---- Clash YAML ----

func looksLikeClash(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		return strings.HasPrefix(line, "proxies:") || strings.HasPrefix(line, "- ") || strings.HasPrefix(line, "name:") || strings.HasPrefix(line, "type:")
	}
	return false
}

// yamlToJSON converts yaml.v2 maps to map[string]any.
func yamlToJSON(v any) any {
	switch value := v.(type) {
	case map[any]any:
		out := make(map[string]any, len(value))
		for k, item := range value {
			out[anyString(k)] = yamlToJSON(item)
		}
		return out
	case []any:
		out := make([]any, len(value))
		for i, item := range value {
			out[i] = yamlToJSON(item)
		}
		return out
	}
	return v
}

func parseClashProxies(text string) ([]*proxyHop, error) {
	var doc any
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return nil, fmt.Errorf("the YAML is not valid: %v", err)
	}
	doc = yamlToJSON(doc)
	var list []any
	switch value := doc.(type) {
	case map[string]any:
		if proxies, ok := value["proxies"].([]any); ok {
			list = proxies
		} else if value["type"] != nil {
			list = []any{value}
		}
	case []any:
		list = value
	}
	if len(list) == 0 {
		return nil, errors.New("the YAML has no proxies")
	}
	var hops []*proxyHop
	for i, item := range list {
		proxy := anyMap(item)
		if proxy == nil {
			return nil, fmt.Errorf("proxy %d is not a mapping", i+1)
		}
		source, _ := yaml.Marshal(map[string]any{"proxies": []any{proxy}})
		hop, err := clashProxyHop(proxy, string(source))
		if err != nil {
			name := anyString(proxy["name"])
			if name == "" {
				name = strconv.Itoa(i + 1)
			}
			return nil, fmt.Errorf("proxy %s: %w", name, err)
		}
		hops = append(hops, hop)
	}
	return hops, nil
}

// clashLink rewrites a Clash vless/vmess proxy as share-link fields so the
// link importer handles both the same way.
func clashLink(p map[string]any) *shareLink {
	l := &shareLink{Scheme: anyString(p["type"]), User: strings.TrimSpace(anyString(p["uuid"])), Host: aceHost(anyString(p["server"])), Fragment: anyString(p["name"])}
	if port := anyInt(p["port"]); port > 0 {
		l.Port, l.HasPort = port, true
	}
	add := func(key, value string) {
		if value != "" {
			l.query = append(l.query, queryItem{key, value})
		}
	}
	network := strings.ToLower(anyString(p["network"]))
	switch network {
	case "http":
		add("type", "tcp")
		add("headerType", "http")
		opts := anyMap(p["http-opts"])
		if paths := anyStrings(opts["path"]); len(paths) > 0 {
			add("path", paths[0])
		}
		if hosts := anyStrings(anyMap(opts["headers"])["Host"]); len(hosts) > 0 {
			add("host", strings.Join(hosts, ","))
		}
		add("method", anyString(opts["method"]))
	case "h2":
		add("type", "http")
		opts := anyMap(p["h2-opts"])
		add("host", strings.Join(anyStrings(opts["host"]), ","))
		add("path", anyString(opts["path"]))
	case "ws":
		add("type", "ws")
		opts := anyMap(p["ws-opts"])
		add("path", anyString(opts["path"]))
		var pairs []string
		for name, value := range anyMap(opts["headers"]) {
			if strings.EqualFold(name, "host") {
				add("host", anyString(value))
			} else {
				pairs = append(pairs, name, anyString(value))
			}
		}
		if len(pairs) > 0 {
			add("headers", strings.Join(pairs, "|"))
		}
		if n := anyInt(opts["max-early-data"]); n > 0 {
			add("max_early_data", strconv.Itoa(n))
			add("early_data_header_name", anyString(opts["early-data-header-name"]))
		}
		if anyBool(opts["v2ray-http-upgrade"]) {
			l.query[0].value = "httpupgrade"
		}
	case "grpc":
		add("type", "grpc")
		add("serviceName", anyString(anyMap(p["grpc-opts"])["grpc-service-name"]))
	case "xhttp":
		add("type", "xhttp")
		opts := anyMap(p["xhttp-opts"])
		add("path", anyString(opts["path"]))
		add("host", anyString(opts["host"]))
		add("mode", anyString(opts["mode"]))
	case "", "tcp":
	default:
		add("type", network)
	}
	reality := anyMap(p["reality-opts"])
	switch {
	case reality != nil:
		add("security", "reality")
		add("pbk", anyString(reality["public-key"]))
		add("sid", anyString(reality["short-id"]))
	case anyBool(p["tls"]):
		add("security", "tls")
	default:
		add("security", "none")
	}
	sni := anyString(p["servername"])
	if sni == "" {
		sni = anyString(p["sni"])
	}
	add("sni", sni)
	add("fp", anyString(p["client-fingerprint"]))
	add("alpn", strings.Join(anyStrings(p["alpn"]), ","))
	if anyBool(p["skip-cert-verify"]) {
		add("allowInsecure", "1")
	}
	add("flow", anyString(p["flow"]))
	add("encryption", anyString(p["encryption"]))
	switch enc := anyString(p["packet-encoding"]); enc {
	case "packetaddr", "xudp":
		add("packetEncoding", enc)
	}
	if l.Scheme == "vmess" {
		add("alterId", anyString(p["alterId"]))
		add("encryption", anyString(p["cipher"]))
		if anyBool(p["global-padding"]) {
			add("globalPadding", "1")
		}
		if anyBool(p["authenticated-length"]) {
			add("authenticatedLength", "1")
		}
	}
	if smux := anyMap(p["smux"]); smux != nil && anyBool(smux["enabled"]) {
		add("mux", "1")
		add("mux_protocol", anyString(smux["protocol"]))
		add("mux_max_connections", anyString(smux["max-connections"]))
		add("mux_min_streams", anyString(smux["min-streams"]))
		add("mux_max_streams", anyString(smux["max-streams"]))
		if anyBool(smux["padding"]) {
			add("mux_padding", "1")
		}
	}
	return l
}

func clashProxyHop(p map[string]any, source string) (*proxyHop, error) {
	switch kind := strings.ToLower(anyString(p["type"])); kind {
	case "vless":
		return parseVlessLink(clashLink(p), source)
	case "vmess":
		return buildVmess(clashLink(p), source)
	case "wireguard":
		spec := &wgSpec{Name: anyString(p["name"]), PrivateKey: strings.TrimSpace(anyString(p["private-key"])), PeerHost: aceHost(anyString(p["server"])), PeerPort: anyInt(p["port"]), MTU: anyInt(p["mtu"])}
		spec.PublicKey = strings.TrimSpace(anyString(p["public-key"]))
		spec.PreSharedKey = strings.TrimSpace(anyString(p["pre-shared-key"]))
		spec.Keepalive = anyString(p["persistent-keepalive"])
		if peers, ok := p["peers"].([]any); ok && len(peers) > 0 && spec.PeerHost == "" {
			peer := anyMap(peers[0])
			spec.PeerHost, spec.PeerPort = aceHost(anyString(peer["server"])), anyInt(peer["port"])
			spec.PublicKey = strings.TrimSpace(anyString(peer["public-key"]))
			spec.PreSharedKey = strings.TrimSpace(anyString(peer["pre-shared-key"]))
			if p["reserved"] == nil {
				p["reserved"] = peer["reserved"]
			}
		}
		for _, key := range []string{"ip", "ipv6"} {
			if v := strings.TrimSpace(anyString(p[key])); v != "" {
				spec.Addresses = append(spec.Addresses, v)
			}
		}
		if r := p["reserved"]; r != nil {
			text := anyString(r)
			if list, ok := r.([]any); ok {
				parts := make([]string, len(list))
				for i, item := range list {
					parts[i] = anyString(item)
				}
				text = strings.Join(parts, ",")
			}
			reserved, err := parseReserved(text)
			if err != nil {
				return nil, err
			}
			spec.Reserved = reserved
		}
		for key, value := range anyMap(p["amnezia-wg-option"]) {
			spec.setAWG(normalizeKeyName(key), anyString(value))
		}
		return spec.hop(source)
	case "masque":
		spec := &masqueSpec{Name: anyString(p["name"]), Server: aceHost(anyString(p["server"])), Port: anyInt(p["port"]), MTU: anyInt(p["mtu"])}
		spec.PrivateKey = masqueLinkKey(anyString(p["private-key"]))
		spec.PeerKey = masqueLinkKey(anyString(p["public-key"]))
		for _, key := range []string{"ip", "ipv6"} {
			if v := strings.TrimSpace(anyString(p[key])); v != "" {
				spec.Addresses = append(spec.Addresses, v)
			}
		}
		spec.SNI = anyString(p["sni"])
		spec.Insecure = anyBool(p["skip-cert-verify"])
		switch network := strings.ToLower(anyString(p["network"])); network {
		case "h2":
			spec.HTTPVersion = 2
		case "h3-l4proxy":
			spec.Warnings = append(spec.Warnings, "h3-l4proxy carries only TCP, so plain HTTP/3 was used.")
			spec.HTTPVersion, spec.NoFallback = 3, true
		default:
			spec.HTTPVersion, spec.NoFallback = 3, true
		}
		return spec.hop(source)
	case "":
		return nil, errors.New("the proxy has no type")
	default:
		return nil, fmt.Errorf("Clash proxies of type %q are not supported; use vless, vmess, wireguard or masque", kind)
	}
}

// ---- JSON ----

// parseProxyJSON takes a sing-box outbound or endpoint, an Xray VLESS
// outbound, a list of them, or a config with outbounds/endpoints.
func parseProxyJSON(text string) ([]*proxyHop, error) {
	var doc any
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	if err := decoder.Decode(&doc); err != nil {
		return nil, fmt.Errorf("the JSON is not valid: %v", err)
	}
	var objects []map[string]any
	switch value := doc.(type) {
	case []any:
		for _, item := range value {
			if m := anyMap(item); m != nil {
				objects = append(objects, m)
			}
		}
	case map[string]any:
		if value["type"] != nil || value["protocol"] != nil {
			objects = append(objects, value)
		}
		for _, key := range []string{"endpoints", "outbounds"} {
			if list, ok := value[key].([]any); ok {
				for _, item := range list {
					if m := anyMap(item); m != nil {
						objects = append(objects, m)
					}
				}
			}
		}
	}
	var hops []*proxyHop
	for _, obj := range objects {
		kind := strings.ToLower(anyString(obj["type"]))
		protocol := strings.ToLower(anyString(obj["protocol"]))
		// Config files carry direct/block/dns helpers next to the proxies.
		switch kind {
		case "direct", "block", "dns", "selector", "urltest":
			continue
		}
		switch protocol {
		case "freedom", "blackhole", "dns":
			continue
		}
		source, _ := json.Marshal(obj)
		clean := map[string]any{}
		for k, v := range obj {
			if k != "tag" && k != "detour" {
				clean[k] = v
			}
		}
		hop := &proxyHop{Name: anyString(obj["tag"]), Source: string(source)}
		switch {
		case kind == "vless" || kind == "vmess":
			hop.Protocol, hop.Core, hop.Box = kind, coreSingBox, clean
			hop.Server, hop.Port = anyString(obj["server"]), anyInt(obj["server_port"])
		case kind == "wireguard" || kind == "masque":
			hop.Protocol, hop.Core, hop.Box, hop.Endpoint = kind, coreSingBox, clean, true
			if kind == "wireguard" {
				if clean["amnezia_wg"] != nil {
					hop.Protocol = "amneziawg"
				}
				if peers, ok := obj["peers"].([]any); ok && len(peers) > 0 {
					peer := anyMap(peers[0])
					hop.Server, hop.Port = anyString(peer["address"]), anyInt(peer["port"])
				}
				if hop.Server == "" {
					return nil, errors.New("a WireGuard outbound must be in the endpoint form with peers")
				}
			} else {
				hop.Server, hop.Port = anyString(obj["server"]), anyInt(obj["server_port"])
			}
		case protocol == "vless":
			hop.Protocol, hop.Core, hop.Xray = "vless", coreXray, clean
			settings := anyMap(obj["settings"])
			hop.Server, hop.Port = anyString(settings["address"]), anyInt(settings["port"])
			if vnext, ok := settings["vnext"].([]any); ok && len(vnext) > 0 {
				server := anyMap(vnext[0])
				hop.Server, hop.Port = anyString(server["address"]), anyInt(server["port"])
			}
		case kind != "":
			return nil, fmt.Errorf("sing-box %q outbounds are not supported; use vless, vmess, wireguard or masque", kind)
		default:
			return nil, fmt.Errorf("Xray %q outbounds are not supported; only vless is", protocol)
		}
		if hop.Server == "" {
			return nil, errors.New("the outbound has no server address")
		}
		hops = append(hops, hop)
	}
	if len(hops) == 0 {
		return nil, errors.New("the JSON has no VLESS, VMess, WireGuard or MASQUE outbound")
	}
	return hops, nil
}

// ---- entry point ----

func nonEmptyLines(text string) []string {
	var out []string
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "//") {
			out = append(out, line)
		}
	}
	return out
}

// parseProxyEntry turns pasted text into hops: a WireGuard .conf, JSON,
// Clash YAML, a base64 subscription body, or share links one per line.
func parseProxyEntry(text string) ([]*proxyHop, error) {
	text = strings.TrimSpace(strings.TrimPrefix(text, "\ufeff"))
	if text == "" {
		return nil, errors.New("proxy chain is empty")
	}
	if isWireGuardConf(text) {
		hop, err := parseWireGuardConf(text, "")
		if err != nil {
			return nil, err
		}
		return []*proxyHop{hop}, nil
	}
	if strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[") {
		return parseProxyJSON(text)
	}
	lines := nonEmptyLines(text)
	if len(lines) == 1 && !strings.Contains(lines[0], "://") {
		if data, err := decodeBase64Loose(lines[0]); err == nil && strings.Contains(string(data), "://") {
			lines = nonEmptyLines(string(data))
		}
	}
	if len(lines) > 0 && !strings.Contains(lines[0], "://") && looksLikeClash(text) {
		return parseClashProxies(text)
	}
	var hops []*proxyHop
	for i, line := range lines {
		hop, err := parseProxyLink(line)
		if err != nil {
			if len(lines) > 1 {
				return nil, fmt.Errorf("line %d: %w", i+1, err)
			}
			return nil, err
		}
		hops = append(hops, hop)
	}
	if len(hops) == 0 {
		return nil, errors.New("proxy chain is empty")
	}
	return hops, nil
}
