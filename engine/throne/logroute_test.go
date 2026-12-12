package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestClassifyLogLine(t *testing.T) {
	cases := []struct {
		line string
		want logSink
	}{
		// Lines pvpn_cli/handshake.py counts in awg.log.
		{"DEBUG[0000] endpoint/wireguard[proxy]: peer(abcd…wxyz) - Sending handshake initiation", sinkStdout},
		{"+0100 2026-12-12 11:00:00 DEBUG endpoint/wireguard[proxy]: peer(abcd…wxyz) - Received handshake response", sinkStdout},
		{"DEBUG[0005] endpoint/wireguard[proxy]: peer(abcd…wxyz) - Handshake did not complete after 5 seconds, retrying (try 2)", sinkStdout},
		{"DEBUG[0025] endpoint/wireguard[proxy]: peer(abcd…wxyz) - Sending keepalive packet", sinkStdout},
		// Destinations never reach disk, whatever the level.
		{"INFO[0000] [2840941165 0ms] inbound/tun[tun-in]: inbound connection to 93.184.216.34:443", sinkDrop},
		{"INFO[0000] [2840941165 0ms] inbound/tun[tun-in]: inbound connection from 10.2.0.2:51234", sinkDrop},
		{"ERROR[0016] [4064830246 13.80s] connection: open connection to 93.184.216.34:443 using outbound/wireguard[proxy]: go: handshake: context canceled", sinkDrop},
		// Worker noise is dropped, problems are kept.
		{"DEBUG[0000] endpoint/wireguard[proxy]: routine: encryption worker 6 - started", sinkDrop},
		{"INFO[0000] network: default interface wlo1, index 3", sinkDrop},
		{"WARN[0001] dns: lookup failed for engage.cloudflareclient.com", sinkStderr},
		{"FATAL[0000] start service: create tun: permission denied", sinkStderr},
		// The engine's own messages are not sing-box lines.
		{"[Engine] VPN Tunnel is UP and running.", sinkStderr},
		{"IPC config update failed: bad key", sinkStderr},
	}
	for _, c := range cases {
		if got := classifyLogLine(c.line); got != c.want {
			t.Errorf("classifyLogLine(%q) = %v, want %v", c.line, got, c.want)
		}
	}
}

func TestPumpLogsSplitsStreams(t *testing.T) {
	input := strings.Join([]string{
		"[Engine] Starting Throne core for awg0 (10.2.0.2/32, MTU 1280)...",
		"DEBUG[0000] endpoint/wireguard[proxy]: peer(a…b) - Sending handshake initiation",
		"INFO[0000] [1 0ms] inbound/tun[tun-in]: inbound connection to 1.1.1.1:443",
		"DEBUG[0000] endpoint/wireguard[proxy]: peer(a…b) - Received handshake response",
		"ERROR[0001] endpoint/wireguard[proxy]: failed to send handshake initiation: no route",
	}, "\n")
	var stdout, stderr bytes.Buffer
	pumpLogs(strings.NewReader(input), &stdout, &stderr, nil)

	out := stdout.String()
	if strings.Count(out, "\n") != 3 || !strings.Contains(out, "Received handshake response") {
		t.Errorf("stdout = %q", out)
	}
	errOut := stderr.String()
	if !strings.Contains(errOut, "[Engine] Starting") || strings.Contains(errOut, "handshake") {
		t.Errorf("stderr = %q", errOut)
	}
	if strings.Contains(out+errOut, "1.1.1.1") {
		t.Errorf("a destination address leaked into the logs")
	}
}
