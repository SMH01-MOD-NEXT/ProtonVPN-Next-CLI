package main

// Share-link parsing for the proxy chain. It follows Throne's importers
// (src/configs/outbounds/*.cpp and common/*.cpp) so a link Throne takes is
// taken here too: QUrl's tolerant parsing, the same parameter aliases, and the
// same VLESS split between sing-box and Xray.

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

const maxChainHops = 4

type hopCore string

const (
	coreSingBox hopCore = "sing-box"
	coreXray    hopCore = "xray"
)

// proxyHop is one parsed proxy. Box holds the sing-box outbound or endpoint
// and Xray the Xray outbound, both without tag and detour.
type proxyHop struct {
	Name     string
	Protocol string
	Server   string
	Port     int
	Core     hopCore
	Endpoint bool
	Box      map[string]any
	Xray     map[string]any
	Source   string
	Warnings []string
}

func (h *proxyHop) warn(format string, args ...any) {
	h.Warnings = append(h.Warnings, fmt.Sprintf(format, args...))
}

type queryItem struct{ key, value string }

// shareLink is a URL split the way QUrl's tolerant mode does it: the userinfo
// ends at the last '@', and bad percent escapes stay literal.
type shareLink struct {
	Scheme   string
	User     string
	Host     string
	Port     int
	HasPort  bool
	Path     string
	Fragment string
	query    []queryItem
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

// pctDecode decodes %XX and keeps '+' and malformed escapes as they are,
// like QUrl::FullyDecoded.
func pctDecode(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// aceHost turns an internationalized host into its ASCII form; IP literals and
// hosts idna refuses are kept.
func aceHost(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return host
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return host
	}
	if ascii, err := idna.Lookup.ToASCII(host); err == nil && ascii != "" {
		return ascii
	}
	return strings.ToLower(host)
}

func parseShareLink(raw string) (*shareLink, error) {
	raw = strings.TrimSpace(raw)
	schemeEnd := strings.Index(raw, "://")
	if schemeEnd <= 0 {
		return nil, errors.New("this is not a link")
	}
	l := &shareLink{Scheme: strings.ToLower(raw[:schemeEnd])}
	rest := raw[schemeEnd+3:]
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		l.Fragment = strings.TrimSpace(pctDecode(rest[i+1:]))
		rest = rest[:i]
	}
	rawQuery := ""
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		rawQuery = rest[i+1:]
		rest = rest[:i]
	}
	authority := rest
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		l.User = pctDecode(rest[:i])
		authority = rest[i+1:]
	}
	if i := strings.IndexByte(authority, '/'); i >= 0 {
		l.Path = pctDecode(authority[i:])
		authority = authority[:i]
	}
	host, portText := authority, ""
	if strings.HasPrefix(authority, "[") {
		end := strings.IndexByte(authority, ']')
		if end < 0 {
			return nil, errors.New("the IPv6 server address has no closing ']'")
		}
		host = authority[1:end]
		after := authority[end+1:]
		if strings.HasPrefix(after, ":") {
			portText = after[1:]
		} else if after != "" {
			return nil, fmt.Errorf("unexpected text %q after the server address", after)
		}
	} else if strings.Count(authority, ":") == 1 {
		i := strings.IndexByte(authority, ':')
		host, portText = authority[:i], authority[i+1:]
	}
	if portText != "" {
		port, err := strconv.Atoi(portText)
		if err != nil || port < 0 || port > 65535 {
			return nil, fmt.Errorf("the port %q is not a number from 1 to 65535", portText)
		}
		l.Port, l.HasPort = port, true
	}
	// QUrl decodes a zone written as %25 back to '%'.
	l.Host = aceHost(pctDecode(host))
	for _, part := range strings.Split(rawQuery, "&") {
		if part == "" {
			continue
		}
		key, value, _ := strings.Cut(part, "=")
		l.query = append(l.query, queryItem{pctDecode(key), pctDecode(value)})
	}
	return l, nil
}

func (l *shareLink) has(key string) bool {
	for _, item := range l.query {
		if item.key == key {
			return true
		}
	}
	return false
}

// get returns the first value of key, like QUrlQuery::queryItemValue.
func (l *shareLink) get(key string) string {
	for _, item := range l.query {
		if item.key == key {
			return item.value
		}
	}
	return ""
}

// pick reads keys in order and lets a later present key win, matching
// Throne's chains of `if (hasQueryItem(a)) ...; if (hasQueryItem(b)) ...`.
func (l *shareLink) pick(keys ...string) (string, bool) {
	value, found := "", false
	for _, key := range keys {
		if l.has(key) {
			value, found = l.get(key), true
		}
	}
	return value, found
}

// first returns the value of the first key present.
func (l *shareLink) first(keys ...string) (string, bool) {
	for _, key := range keys {
		if l.has(key) {
			return l.get(key), true
		}
	}
	return "", false
}

func (l *shareLink) portOr(fallback int) int {
	if !l.HasPort || l.Port == 0 {
		return fallback
	}
	return l.Port
}

func truthy(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func splitTrim(value, sep string) []string {
	var out []string
	for _, part := range strings.Split(value, sep) {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// decodeBase64Loose accepts standard and URL-safe base64, padded or not.
func decodeBase64Loose(text string) ([]byte, error) {
	text = strings.Map(func(r rune) rune {
		if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			return -1
		}
		return r
	}, text)
	text = strings.TrimRight(text, "=")
	if data, err := base64.RawStdEncoding.DecodeString(text); err == nil {
		return data, nil
	}
	return base64.RawURLEncoding.DecodeString(text)
}

// normalizeXrayNetwork folds Xray's network aliases (NormalizeXrayNetwork).
func normalizeXrayNetwork(network string) string {
	switch n := strings.ToLower(strings.TrimSpace(network)); n {
	case "", "tcp":
		return "raw"
	case "splithttp":
		return "xhttp"
	case "websocket":
		return "ws"
	case "mkcp":
		return "kcp"
	default:
		return n
	}
}

var xrayNetworks = map[string]bool{"raw": true, "xhttp": true, "ws": true, "httpupgrade": true, "grpc": true, "kcp": true, "xdrive": true}

// parseProxyLink parses one share link.
func parseProxyLink(raw string) (*proxyHop, error) {
	raw = strings.TrimSpace(raw)
	lower := strings.ToLower(raw)
	switch {
	case strings.HasPrefix(lower, "vmess://"):
		return parseVmessLink(raw)
	case strings.HasPrefix(lower, "vless://"):
		l, err := parseShareLink(raw)
		if err != nil {
			return nil, err
		}
		return parseVlessLink(l, raw)
	case strings.HasPrefix(lower, "wg://"), strings.HasPrefix(lower, "wireguard://"),
		strings.HasPrefix(lower, "awg://"), strings.HasPrefix(lower, "amneziawg://"), strings.HasPrefix(lower, "warp://"):
		l, err := parseShareLink(raw)
		if err != nil {
			return nil, err
		}
		return parseWireGuardLink(l, raw)
	case strings.HasPrefix(lower, "masque://"):
		return parseMasqueLink(raw)
	}
	if i := strings.Index(lower, "://"); i > 0 {
		return nil, fmt.Errorf("%s:// links are not supported; use VLESS, VMess, WireGuard, AmneziaWG or MASQUE", lower[:i])
	}
	return nil, errors.New("this is not a supported proxy link or configuration")
}

// ---- TLS, transport and multiplex for sing-box outbounds ----

var utlsFingerprints = map[string]bool{
	"chrome_psk": true, "chrome_psk_shuffle": true, "chrome_padding_psk_shuffle": true, "chrome_pq": true,
	"chrome_pq_psk": true, "chrome": true, "firefox": true, "edge": true, "safari": true, "360": true,
	"qq": true, "ios": true, "android": true, "random": true, "randomized": true,
}

func linkEnablesTLS(l *shareLink) bool {
	switch strings.ToLower(strings.TrimSpace(l.get("security"))) {
	case "tls", "true", "1", "reality":
		return true
	case "none", "false", "0":
		return false
	}
	name := l.get("sni")
	if l.has("peer") {
		name = l.get("peer")
	}
	return strings.TrimSpace(name) != ""
}

func echPEM(config string) string {
	return "-----BEGIN ECH CONFIGS-----\n" + config + "\n-----END ECH CONFIGS-----"
}

// singTLSFromLink mirrors TLS::ParseFromLink with its uTLS, ECH and REALITY parts.
func singTLSFromLink(l *shareLink, hop *proxyHop) (map[string]any, error) {
	if !linkEnablesTLS(l) {
		return nil, nil
	}
	tls := map[string]any{"enabled": true}
	if name, ok := l.pick("sni", "peer"); ok && strings.TrimSpace(name) != "" {
		tls["server_name"] = aceHost(name)
	}
	if truthy(l.get("disable_sni")) {
		tls["disable_sni"] = true
	}
	if value, ok := l.pick("allowInsecure", "allow_insecure", "insecure"); ok && truthy(value) {
		tls["insecure"] = true
	}
	if alpn := splitTrim(l.get("alpn"), ","); len(alpn) > 0 {
		tls["alpn"] = alpn
	}
	if v := strings.TrimSpace(l.get("tls_min_version")); v != "" {
		tls["min_version"] = v
	}
	if v := strings.TrimSpace(l.get("tls_max_version")); v != "" {
		tls["max_version"] = v
	}
	if v, ok := l.pick("pcs", "pinSHA256"); ok && strings.TrimSpace(v) != "" {
		tls["certificate_sha256"] = splitTrim(strings.ReplaceAll(v, "~", ","), ",")
	}
	if v := strings.TrimSpace(l.get("tls_certificate_public_key_sha256")); v != "" {
		tls["certificate_public_key_sha256"] = splitTrim(v, ",")
	}
	if truthy(l.get("tls_fragment")) {
		tls["fragment"] = true
	}
	if truthy(l.get("tls_record_fragment")) {
		tls["record_fragment"] = true
	}
	fingerprint := strings.ToLower(strings.TrimSpace(l.get("fp")))
	if fingerprint != "" && fingerprint != "none" {
		if !utlsFingerprints[fingerprint] {
			hop.warn("Unknown TLS fingerprint %q, chrome was used.", fingerprint)
			fingerprint = "chrome"
		}
		tls["utls"] = map[string]any{"enabled": true, "fingerprint": fingerprint}
	}
	if ech := strings.TrimSpace(l.get("ech")); ech != "" {
		if _, err := decodeBase64Loose(ech); err == nil {
			tls["ech"] = map[string]any{"enabled": true, "config": []string{echPEM(ech)}}
		} else {
			tls["ech"] = map[string]any{"enabled": true, "query_server_name": strings.SplitN(ech, "+", 2)[0]}
		}
	}
	if strings.EqualFold(strings.TrimSpace(l.get("security")), "reality") {
		pbk := strings.TrimSpace(l.get("pbk"))
		if pbk == "" {
			return nil, errors.New("REALITY needs the server's public key (the pbk parameter)")
		}
		reality := map[string]any{"enabled": true, "public_key": pbk}
		if sid := strings.TrimSpace(l.get("sid")); sid != "" {
			reality["short_id"] = sid
		}
		tls["reality"] = reality
		// sing-box REALITY runs only over uTLS.
		if _, ok := tls["utls"]; !ok {
			tls["utls"] = map[string]any{"enabled": true, "fingerprint": "chrome"}
		}
		delete(tls, "alpn")
	}
	return tls, nil
}

// linkHeaders reads the `headers` parameter: name|value pairs.
func linkHeaders(l *shareLink, hop *proxyHop) map[string]any {
	if !l.has("headers") {
		return nil
	}
	parts := strings.Split(l.get("headers"), "|")
	if len(parts)%2 != 0 {
		hop.warn("The headers parameter must hold name|value pairs, so it was ignored.")
		return nil
	}
	headers := map[string]any{}
	for i := 0; i+1 < len(parts); i += 2 {
		if name := strings.TrimSpace(parts[i]); name != "" {
			headers[name] = parts[i+1]
		}
	}
	return headers
}

// takeWsEarlyData moves `?ed=N` out of a WebSocket path into max_early_data.
func takeWsEarlyData(transport map[string]any, path string) string {
	base, query, found := strings.Cut(path, "?")
	if !found {
		return path
	}
	var kept []string
	for _, part := range strings.Split(query, "&") {
		key, value, _ := strings.Cut(part, "=")
		if key == "ed" {
			if n, err := strconv.Atoi(value); err == nil && n > 0 {
				transport["max_early_data"] = n
				transport["early_data_header_name"] = "Sec-WebSocket-Protocol"
				continue
			}
		}
		if part != "" {
			kept = append(kept, part)
		}
	}
	if len(kept) == 0 {
		return base
	}
	return base + "?" + strings.Join(kept, "&")
}

// singTransport builds the sing-box V2Ray transport (Transport::ParseFromLink).
func singTransport(network, host, path, method string, headers map[string]any, l *shareLink, hop *proxyHop) (map[string]any, error) {
	switch network {
	case "", "tcp", "raw":
		return nil, nil
	case "ws", "websocket":
		t := map[string]any{"type": "ws"}
		if path != "" {
			t["path"] = takeWsEarlyData(t, path)
		}
		if l != nil {
			if n, err := strconv.Atoi(l.get("max_early_data")); err == nil && n > 0 {
				t["max_early_data"] = n
			}
			if n, err := strconv.Atoi(l.get("ed")); err == nil && n > 0 {
				t["max_early_data"] = n
				t["early_data_header_name"] = "Sec-WebSocket-Protocol"
			}
			if name := l.get("early_data_header_name"); name != "" {
				t["early_data_header_name"] = name
			}
		}
		if headers == nil {
			headers = map[string]any{}
		}
		if host != "" {
			headers["Host"] = host
		}
		if len(headers) > 0 {
			t["headers"] = headers
		}
		return t, nil
	case "httpupgrade":
		t := map[string]any{"type": "httpupgrade"}
		if host != "" {
			t["host"] = host
		}
		if path != "" {
			t["path"] = path
		}
		if len(headers) > 0 {
			t["headers"] = headers
		}
		return t, nil
	case "grpc":
		t := map[string]any{"type": "grpc"}
		if path != "" {
			t["service_name"] = path
		}
		if l != nil && truthy(l.get("permit_without_stream")) {
			t["permit_without_stream"] = true
		}
		return t, nil
	case "http", "h2":
		t := map[string]any{"type": "http"}
		if hosts := splitTrim(host, ","); len(hosts) > 0 {
			t["host"] = hosts
		}
		if path != "" {
			t["path"] = path
		}
		if method != "" {
			t["method"] = method
		}
		if len(headers) > 0 {
			t["headers"] = headers
		}
		return t, nil
	case "quic":
		return map[string]any{"type": "quic"}, nil
	}
	return nil, fmt.Errorf("the %q transport is not supported here", network)
}

func singTransportFromLink(l *shareLink, hop *proxyHop) (map[string]any, error) {
	network := strings.ToLower(strings.TrimSpace(l.get("type")))
	method := l.get("method")
	if network == "raw" {
		network = "tcp"
	}
	if network == "tcp" && l.get("headerType") == "http" || network == "h2" || network == "rawhttp" {
		network = "http"
		if method == "" && l.get("headerType") == "http" {
			method = "GET"
		}
	}
	path := l.get("path")
	if network == "grpc" {
		path = l.get("serviceName")
	}
	t, err := singTransport(network, l.get("host"), path, method, linkHeaders(l, hop), l, hop)
	if err != nil || t == nil {
		return t, err
	}
	for _, key := range []string{"idle_timeout", "ping_timeout"} {
		if v := strings.TrimSpace(l.get(key)); v != "" && t["type"] != "ws" && t["type"] != "httpupgrade" {
			if _, err := strconv.Atoi(v); err == nil {
				v += "s"
			}
			t[key] = v
		}
	}
	return t, nil
}

func multiplexFromLink(l *shareLink) map[string]any {
	if !truthy(l.get("mux")) {
		return nil
	}
	m := map[string]any{"enabled": true}
	if p := strings.TrimSpace(l.get("mux_protocol")); p != "" {
		m["protocol"] = p
	}
	for link, key := range map[string]string{"mux_max_connections": "max_connections", "mux_min_streams": "min_streams", "mux_max_streams": "max_streams"} {
		if n, err := strconv.Atoi(l.get(link)); err == nil && n > 0 {
			m[key] = n
		}
	}
	if truthy(l.get("mux_padding")) {
		m["padding"] = true
	}
	if truthy(l.get("brutal_enabled")) {
		up, _ := strconv.Atoi(l.get("brutal_up"))
		down, _ := strconv.Atoi(l.get("brutal_down"))
		if up <= 0 {
			up = 1
		}
		if down <= 0 {
			down = 1
		}
		m["brutal"] = map[string]any{"enabled": true, "up_mbps": up, "down_mbps": down}
	}
	return m
}

// ---- VLESS ----

// useXrayVless is Throne's useXrayVless(link) with the default preference:
// Xray only for what sing-box cannot carry.
func useXrayVless(l *shareLink) bool {
	transport := normalizeXrayNetwork(l.get("type"))
	if strings.TrimSpace(l.get("type")) == "" {
		transport = ""
	}
	reality := strings.EqualFold(strings.TrimSpace(l.get("security")), "reality")
	encryption := l.get("encryption")
	xrayOnly := l.has("fm") || l.has("finalmask") || l.has("vcn") || l.has("cs") ||
		strings.EqualFold(strings.TrimSpace(l.get("flow")), "xtls-rprx-vision-udp443") ||
		(encryption != "" && encryption != "none") ||
		l.get("extra") != "" ||
		(reality && strings.TrimSpace(l.get("pqv")) != "") ||
		(transport == "grpc" && strings.HasPrefix(l.get("serviceName"), "/"))
	rawHTTPOverTLS := (transport == "" || transport == "raw") && l.get("headerType") == "http" && linkEnablesTLS(l)
	if transport != "" && !xrayNetworks[transport] {
		return xrayOnly
	}
	if transport == "kcp" {
		return true
	}
	if !xrayOnly && reality && (transport == "ws" || transport == "httpupgrade") {
		return false
	}
	return xrayOnly || rawHTTPOverTLS || transport == "xhttp" || transport == "xdrive"
}

func parseVlessLink(l *shareLink, source string) (*proxyHop, error) {
	uuid := strings.TrimSpace(l.User)
	if uuid == "" {
		return nil, errors.New("the VLESS link has no user ID before '@'")
	}
	if l.Host == "" {
		return nil, errors.New("the link has no server address")
	}
	hop := &proxyHop{Name: l.Fragment, Protocol: "vless", Server: l.Host, Port: l.portOr(443), Source: source}
	if useXrayVless(l) {
		return hop, buildXrayVless(l, uuid, hop)
	}
	hop.Core = coreSingBox
	out := map[string]any{"type": "vless", "server": hop.Server, "server_port": hop.Port, "uuid": uuid}
	flow := strings.ToLower(strings.TrimSpace(l.get("flow")))
	switch flow {
	case "", "none":
	case "xtls-rprx-vision":
		out["flow"] = flow
	default:
		hop.warn("Unknown VLESS flow %q, so none was used.", flow)
	}
	switch encoding := strings.TrimSpace(l.get("packetEncoding")); encoding {
	case "", "xudp":
		out["packet_encoding"] = "xudp"
	case "packetaddr":
		out["packet_encoding"] = encoding
	case "none":
	default:
		hop.warn("Unknown packet encoding %q, so none was used. Use packetaddr or xudp.", encoding)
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
	// Vision runs only directly over TLS; Throne drops it otherwise.
	if out["flow"] != nil && (tls == nil || transport != nil) {
		delete(out, "flow")
		hop.warn("The xtls-rprx-vision flow needs TLS or REALITY over a raw connection, so it was dropped.")
	}
	if mux := multiplexFromLink(l); mux != nil && out["flow"] == nil {
		out["multiplex"] = mux
	}
	hop.Box = out
	return hop, nil
}

// buildXrayVless builds the Xray outbound (xrayVless + xrayStreamSetting).
func buildXrayVless(l *shareLink, uuid string, hop *proxyHop) error {
	hop.Core = coreXray
	encryption := strings.TrimSpace(l.get("encryption"))
	if encryption == "" {
		encryption = "none"
	}
	settings := map[string]any{"address": hop.Server, "port": hop.Port, "id": uuid, "encryption": encryption}
	if flow := strings.ToLower(strings.TrimSpace(l.get("flow"))); flow != "" && flow != "none" {
		if flow != "xtls-rprx-vision" && flow != "xtls-rprx-vision-udp443" {
			hop.warn("Unknown VLESS flow %q, so none was used.", flow)
		} else {
			settings["flow"] = flow
		}
	}
	stream := map[string]any{}
	if key, ok := l.first("fm", "finalmask"); ok {
		var mask any
		if err := json.Unmarshal([]byte(l.get(key)), &mask); err != nil {
			hop.warn("The finalmask value is not valid JSON (%v), so it was ignored.", err)
		} else if obj, ok := mask.(map[string]any); ok {
			stream["finalmask"] = obj
		} else {
			hop.warn("The finalmask value must be a JSON object, so it was ignored.")
		}
	}
	network := normalizeXrayNetwork(l.get("type"))
	if !xrayNetworks[network] {
		return fmt.Errorf("Xray does not support the %q network; use raw, xhttp, ws, httpupgrade, grpc or kcp", network)
	}
	if network == "xdrive" {
		return errors.New("XDRIVE has no share-link format. Import the server's JSON configuration instead")
	}
	stream["network"] = network
	if network == "raw" && l.get("headerType") == "http" {
		request := map[string]any{}
		if paths := splitTrim(l.get("path"), ","); len(paths) > 0 {
			request["path"] = paths
		}
		if hosts := splitTrim(l.get("host"), ","); len(hosts) > 0 {
			for i := range hosts {
				hosts[i] = aceHost(hosts[i])
			}
			request["headers"] = map[string]any{"Host": hosts}
		}
		header := map[string]any{"type": "http"}
		if len(request) > 0 {
			header["request"] = request
		}
		stream["rawSettings"] = map[string]any{"header": header}
	}
	security := "none"
	if l.has("security") {
		security = strings.ToLower(strings.TrimSpace(l.get("security")))
	}
	switch security {
	case "tls":
		tls := map[string]any{}
		if name, ok := l.pick("sni", "peer", "server_name"); ok && strings.TrimSpace(name) != "" {
			tls["serverName"] = strings.TrimSpace(name)
		}
		if v, ok := l.pick("pcs"); ok {
			tls["pinnedPeerCertSha256"] = v
		} else if v, ok := l.pick("pinSHA256"); ok {
			tls["pinnedPeerCertSha256"] = v
		}
		if v := l.get("vcn"); v != "" {
			tls["verifyPeerCertByName"] = v
		}
		if alpn := splitTrim(l.get("alpn"), ","); len(alpn) > 0 {
			tls["alpn"] = alpn
		}
		if fp := strings.TrimSpace(l.get("fp")); fp != "" {
			tls["fingerprint"] = fp
		}
		if cs := strings.TrimSpace(l.get("cs")); cs != "" {
			tls["cipherSuites"] = strings.Join(splitTrim(strings.ReplaceAll(cs, ",", ":"), ":"), ":")
		}
		if ech := strings.TrimSpace(l.get("ech")); ech != "" {
			tls["echConfigList"] = ech
		}
		if v, ok := l.pick("allowInsecure", "allow_insecure", "insecure"); ok {
			tls["allowInsecure"] = truthy(v)
		}
		stream["security"] = "tls"
		stream["tlsSettings"] = tls
	case "reality":
		reality := map[string]any{}
		if name, ok := l.pick("sni", "peer"); ok {
			reality["serverName"] = strings.TrimSpace(name)
		}
		pbk := strings.TrimSpace(l.get("pbk"))
		if pbk == "" {
			return errors.New("REALITY needs the server's public key (the pbk parameter)")
		}
		reality["password"] = pbk
		fp := strings.TrimSpace(l.get("fp"))
		if fp == "" {
			fp = "chrome"
		}
		reality["fingerprint"] = fp
		if sid := strings.TrimSpace(l.get("sid")); sid != "" {
			reality["shortId"] = sid
		}
		if spx := l.get("spx"); spx != "" {
			reality["spiderX"] = spx
		}
		if pqv := strings.TrimSpace(l.get("pqv")); pqv != "" {
			reality["mldsa65Verify"] = pqv
		}
		stream["security"] = "reality"
		stream["realitySettings"] = reality
	case "", "none":
	default:
		return fmt.Errorf("unknown security %q; use tls, reality or none", security)
	}
	switch network {
	case "xhttp":
		x := map[string]any{}
		for _, key := range []string{"host", "path", "mode"} {
			if v := l.get(key); v != "" {
				x[key] = v
			}
		}
		if extra := l.get("extra"); extra != "" {
			var obj map[string]any
			if err := json.Unmarshal([]byte(extra), &obj); err == nil {
				x["extra"] = obj
			} else if data, err := decodeBase64Loose(extra); err == nil && json.Unmarshal(data, &obj) == nil {
				x["extra"] = obj
			} else {
				hop.warn("The XHTTP extra value is not a JSON object, so it was ignored.")
			}
		}
		if headers := linkHeaders(l, hop); len(headers) > 0 {
			x["headers"] = headers
		}
		if v := l.get("x_padding_bytes"); v != "" {
			x["xPaddingBytes"] = v
		}
		if l.has("no_grpc_header") {
			x["noGRPCHeader"] = truthy(l.get("no_grpc_header"))
		}
		stream["xhttpSettings"] = x
	case "ws", "httpupgrade":
		w := map[string]any{}
		if v := l.get("host"); v != "" {
			w["host"] = v
		}
		path := l.get("path")
		if n, err := strconv.Atoi(l.get("ed")); err == nil && n > 0 {
			// Xray reads early data from ?ed= in the path.
			if path == "" {
				path = "/"
			}
			separator := "?"
			if strings.Contains(path, "?") {
				separator = "&"
			}
			path += separator + "ed=" + strconv.Itoa(n)
		}
		if path != "" {
			w["path"] = path
		}
		if headers := linkHeaders(l, hop); len(headers) > 0 {
			w["headers"] = headers
		}
		stream[network+"Settings"] = w
	case "grpc":
		g := map[string]any{}
		if v := l.get("authority"); v != "" {
			g["authority"] = v
		}
		if v := l.get("serviceName"); v != "" {
			g["serviceName"] = v
		}
		if l.get("mode") == "multi" {
			g["multiMode"] = true
		}
		stream["grpcSettings"] = g
	case "kcp":
		k := map[string]any{}
		for _, key := range []string{"mtu", "tti"} {
			if n, err := strconv.Atoi(strings.TrimSpace(l.get(key))); err == nil && n > 0 {
				k[key] = n
			}
		}
		if ht := l.get("headerType"); (ht != "" && ht != "none") || l.get("seed") != "" {
			hop.warn("The legacy mKCP headerType and seed are not used; give the mask as finalmask instead.")
		}
		stream["kcpSettings"] = k
	}
	out := map[string]any{"protocol": "vless", "settings": settings, "streamSettings": stream}
	if mux := multiplexFromLink(l); mux != nil && settings["flow"] == nil && network != "xhttp" {
		m := map[string]any{"enabled": true}
		if n, ok := mux["max_streams"]; ok {
			m["concurrency"] = n
		}
		out["mux"] = m
	}
	hop.Xray = out
	return nil
}
