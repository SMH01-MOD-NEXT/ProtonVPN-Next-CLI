package main

// End-to-end tests that need no root: an AmneziaWG server and the engine's
// client config both run in-process on Throne's sing-box. The client gets a
// mixed (SOCKS/HTTP) inbound instead of the tun inbound, everything else is
// exactly what buildEngineConfig produces from a CLI config.

import (
	"cmp"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

type wgKey struct{ private, public string }

func newKey(t *testing.T) wgKey {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return wgKey{
		private: base64.StdEncoding.EncodeToString(key.Bytes()),
		public:  base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()),
	}
}

func freePort(t *testing.T, network string) int {
	t.Helper()
	switch network {
	case "udp":
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		return conn.LocalAddr().(*net.UDPAddr).Port
	default:
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		return ln.Addr().(*net.TCPAddr).Port
	}
}

// targetIP is a non-loopback address of this host, so packets leaving the
// client netstack are not treated as martians. Falls back to loopback.
func targetIP() string {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok && !ipNet.IP.IsLoopback() && ipNet.IP.To4() != nil {
			return ipNet.IP.String()
		}
	}
	return "127.0.0.1"
}

var testAWG = map[string]string{
	"Jc": "4", "Jmin": "10", "Jmax": "50",
	"S1": "15", "S2": "20",
	"H1": "1234567", "H2": "2345678", "H3": "3456789", "H4": "4567890",
	"I1": "<b 0xc2000000011a>",
}

func awgJSON(t *testing.T, params map[string]string) map[string]any {
	t.Helper()
	lower, extra := map[string]string{}, map[string]any{}
	for k, v := range params {
		key := normalizeKeyName(k)
		if jsonKey, option, ok := awgExtraOption(key, v); ok {
			extra[jsonKey] = option
			continue
		}
		lower[key] = v
	}
	out, err := amneziaOptions(lower)
	if err != nil {
		t.Fatal(err)
	}
	return withAWGExtra(out, extra)
}

// testAWG2 adds the AmneziaWG 2 settings, spelled as the CLI writes them.
// Header protection needs at least 12 bytes of padding on every packet type.
func testAWG2(t *testing.T) map[string]string {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	params := maps.Clone(testAWG)
	maps.Copy(params, map[string]string{
		"S3": "16", "S4": "14",
		"Headerprotectionkey":    base64.StdEncoding.EncodeToString(key),
		"Contentpaddingaddition": "1-16",
		"Rekeyaftertime":         "100-140", "Rekeytimeout": "5", "Rejectaftertime": "180",
		"Keepalivetimeout": "10", "Maxhandshakeattempts": "18",
		"PersistentKeepalive": "20-30",
	})
	return params
}

func startServer(t *testing.T, serverKey, clientKey wgKey, port int, params map[string]string) {
	t.Helper()
	warmPort := freePort(t, "tcp")
	config := map[string]any{
		"log": map[string]any{"level": testLogLevel()},
		"endpoints": []map[string]any{{
			"type":        "wireguard",
			"tag":         "wg-server",
			"mtu":         1280,
			"address":     []string{"10.9.0.1/32"},
			"private_key": serverKey.private,
			"listen_port": port,
			"peers": []map[string]any{{
				"public_key":  clientKey.public,
				"allowed_ips": []string{"10.9.0.2/32"},
			}},
			"amnezia_wg": awgJSON(t, params),
		}},
		"inbounds": []map[string]any{{
			"type":        "mixed",
			"tag":         "warm-up",
			"listen":      "127.0.0.1",
			"listen_port": warmPort,
		}},
		"outbounds": []map[string]any{{"type": "direct", "tag": "direct"}},
		"route": map[string]any{
			"rules": []map[string]any{{"inbound": []string{"warm-up"}, "outbound": "wg-server"}},
			"final": "direct",
		},
	}
	content, _ := json.Marshal(config)
	server := &engine{}
	if err := server.Start(&engineSetup{Box: content}); err != nil {
		t.Fatalf("server start: %v", err)
	}
	t.Cleanup(server.Stop)

	// Throne's WireGuard endpoint brings the device up on first use, so a
	// listening server has to be poked once before it binds its UDP port. The
	// request itself is expected to fail.
	fetch(warmPort, "http://10.9.0.2:9/", 500*time.Millisecond)
}

// clientConfig builds the CLI-style ini, converts it like the engine does and
// swaps the tun inbound for a local mixed inbound.
func clientConfig(t *testing.T, serverKey, clientKey wgKey, serverPort, proxyPort int, params map[string]string) []byte {
	t.Helper()
	var ini strings.Builder
	fmt.Fprintf(&ini, "[Interface]\nPrivateKey = %s\nAddress = 10.9.0.2/32\nDNS = 10.9.0.1\nMTU = 1280\n", clientKey.private)
	for _, key := range []string{"Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "I1", "I2", "I3", "I4", "I5"} {
		fmt.Fprintf(&ini, "%s = %s\n", key, params[key])
	}
	for _, key := range []string{"Headerprotectionkey", "Contentpaddingaddition", "Rekeyaftertime", "Rekeytimeout",
		"Rejectaftertime", "Keepalivetimeout", "Maxhandshakeattempts"} {
		if params[key] != "" {
			fmt.Fprintf(&ini, "%s = %s\n", key, params[key])
		}
	}
	fmt.Fprintf(&ini, "\n[Peer]\nPublicKey = %s\nEndpoint = 127.0.0.1:%d\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = %s\n",
		serverKey.public, serverPort, cmp.Or(params["PersistentKeepalive"], "25"))

	cfg, err := parseTunnelConfig(ini.String())
	if err != nil {
		t.Fatal(err)
	}
	options, err := buildOptions(cfg, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	options["log"] = map[string]any{"level": testLogLevel()}
	options["inbounds"] = []map[string]any{{
		"type":        "mixed",
		"tag":         "test-in",
		"listen":      "127.0.0.1",
		"listen_port": proxyPort,
	}}
	content, err := json.Marshal(options)
	if err != nil {
		t.Fatal(err)
	}
	return content
}

func startTarget(t *testing.T) string {
	t.Helper()
	ip := targetIP()
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "through-the-tunnel")
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return "http://" + ln.Addr().String() + "/"
}

// fetch retries until the deadline because the first packets wait for the
// handshake.
func fetch(proxyPort int, target string, deadline time.Duration) (string, error) {
	proxy, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", proxyPort))
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true},
		Timeout:   2 * time.Second,
	}
	stop := time.Now().Add(deadline)
	var lastErr error
	for time.Now().Before(stop) {
		resp, err := client.Get(target)
		if err == nil {
			body, readErr := io.ReadAll(resp.Body)
			resp.Body.Close()
			if readErr == nil {
				return string(body), nil
			}
			err = readErr
		}
		lastErr = err
		time.Sleep(300 * time.Millisecond)
	}
	return "", lastErr
}

func TestE2EAmneziaWGTunnel(t *testing.T) {
	serverKey, clientKey := newKey(t), newKey(t)
	serverPort, proxyPort := freePort(t, "udp"), freePort(t, "tcp")
	target := startTarget(t)

	startServer(t, serverKey, clientKey, serverPort, testAWG)
	client := &engine{}
	if err := client.Start(&engineSetup{Box: clientConfig(t, serverKey, clientKey, serverPort, proxyPort, testAWG)}); err != nil {
		t.Fatalf("client start: %v", err)
	}
	defer client.Stop()

	body, err := fetch(proxyPort, target, 15*time.Second)
	if err != nil {
		t.Fatalf("request through the AWG tunnel failed: %v", err)
	}
	if body != "through-the-tunnel" {
		t.Fatalf("unexpected body %q", body)
	}

	// A broken config must not take the tunnel down: Reload restores the
	// previous one, like the IPC handler expects.
	if err := client.Reload(&engineSetup{Box: []byte(`{"outbounds":[{"type":"no-such-protocol"}]}`)}); err == nil {
		t.Fatal("Reload accepted an invalid config")
	}
	if body, err := fetch(proxyPort, target, 15*time.Second); err != nil || body != "through-the-tunnel" {
		t.Fatalf("tunnel did not survive a failed reload: %q, %v", body, err)
	}
}

func TestE2EPlainWireGuardTunnel(t *testing.T) {
	serverKey, clientKey := newKey(t), newKey(t)
	serverPort, proxyPort := freePort(t, "udp"), freePort(t, "tcp")
	target := startTarget(t)

	startServer(t, serverKey, clientKey, serverPort, map[string]string{})
	client := &engine{}
	if err := client.Start(&engineSetup{Box: clientConfig(t, serverKey, clientKey, serverPort, proxyPort, map[string]string{})}); err != nil {
		t.Fatalf("client start: %v", err)
	}
	defer client.Stop()

	if body, err := fetch(proxyPort, target, 15*time.Second); err != nil || body != "through-the-tunnel" {
		t.Fatalf("request through the WireGuard tunnel failed: %q, %v", body, err)
	}
}

// Mismatched AWG headers must break the handshake, which proves the params
// from the ini really reach the Throne wireguard implementation.
func TestE2EMismatchedAWGParamsFail(t *testing.T) {
	serverKey, clientKey := newKey(t), newKey(t)
	serverPort, proxyPort := freePort(t, "udp"), freePort(t, "tcp")
	target := startTarget(t)

	serverParams := map[string]string{}
	for k, v := range testAWG {
		serverParams[k] = v
	}
	serverParams["H1"] = "7654321"

	startServer(t, serverKey, clientKey, serverPort, serverParams)
	client := &engine{}
	if err := client.Start(&engineSetup{Box: clientConfig(t, serverKey, clientKey, serverPort, proxyPort, testAWG)}); err != nil {
		t.Fatalf("client start: %v", err)
	}
	defer client.Stop()

	if body, err := fetch(proxyPort, target, 6*time.Second); err == nil {
		t.Fatalf("request succeeded with mismatched H1: %q", body)
	}
}

func TestE2EAmneziaWG2Tunnel(t *testing.T) {
	serverKey, clientKey := newKey(t), newKey(t)
	serverPort, proxyPort := freePort(t, "udp"), freePort(t, "tcp")
	target := startTarget(t)
	params := testAWG2(t)

	startServer(t, serverKey, clientKey, serverPort, params)
	client := &engine{}
	if err := client.Start(&engineSetup{Box: clientConfig(t, serverKey, clientKey, serverPort, proxyPort, params)}); err != nil {
		t.Fatalf("client start: %v", err)
	}
	defer client.Stop()

	if body, err := fetch(proxyPort, target, 15*time.Second); err != nil || body != "through-the-tunnel" {
		t.Fatalf("request through the AWG 2 tunnel failed: %q, %v", body, err)
	}
}

// A different header protection key must break the handshake, which proves the
// key from the ini is really used.
func TestE2EMismatchedHeaderProtectionKeyFails(t *testing.T) {
	serverKey, clientKey := newKey(t), newKey(t)
	serverPort, proxyPort := freePort(t, "udp"), freePort(t, "tcp")
	target := startTarget(t)
	serverParams, clientParams := testAWG2(t), testAWG2(t)

	startServer(t, serverKey, clientKey, serverPort, serverParams)
	client := &engine{}
	if err := client.Start(&engineSetup{Box: clientConfig(t, serverKey, clientKey, serverPort, proxyPort, clientParams)}); err != nil {
		t.Fatalf("client start: %v", err)
	}
	defer client.Stop()

	if body, err := fetch(proxyPort, target, 6*time.Second); err == nil {
		t.Fatalf("request succeeded with a different header protection key: %q", body)
	}
}

// PVPN_E2E_DEBUG=1 turns on sing-box debug logs for both ends.
func testLogLevel() string {
	if os.Getenv("PVPN_E2E_DEBUG") != "" {
		return "debug"
	}
	return "warn"
}
