package main

import (
	"bufio"
	"io"
	"os"
	"regexp"
	"strings"
)

// The CLI reads two streams from the engine, as it did with amneziawg-go:
//
//   - stdout goes to awg.log. pvpn_cli/handshake.py counts the WireGuard
//     "sending handshake initiation" / "received handshake response" lines in
//     it to decide whether the tunnel is really connected.
//   - stderr goes to client.log and carries the engine's own messages and
//     errors.
//
// sing-box writes everything to one writer, so its output is split here. Those
// handshake lines are logged at debug level, so the engine runs sing-box at
// debug and drops what the CLI does not need. That includes the per-connection
// lines: they name every destination the user visits, and a VPN must not keep
// a browsing history on disk.

type logSink int

const (
	sinkDrop logSink = iota
	sinkStdout
	sinkStderr
)

var logLevelPattern = regexp.MustCompile(`(?:^|\s)(TRACE|DEBUG|INFO|WARN|ERROR|FATAL|PANIC)(?:\[|\s)`)

func classifyLogLine(line string) logSink {
	match := logLevelPattern.FindStringSubmatch(line)
	if match == nil {
		// Not a sing-box line: the engine's own messages, Go runtime output.
		return sinkStderr
	}
	lower := strings.ToLower(line)
	if strings.Contains(lower, "connection to ") || strings.Contains(lower, "connection from ") {
		return sinkDrop
	}
	if strings.Contains(lower, "handshake") || strings.Contains(lower, "keepalive") || strings.Contains(lower, "keypair") {
		return sinkStdout
	}
	switch match[1] {
	case "WARN", "ERROR", "FATAL", "PANIC":
		return sinkStderr
	}
	return sinkDrop
}

// NetShield rejections are counted in stats before the line is classified;
// they are debug lines, so the queried domain never reaches a log file.
func pumpLogs(r io.Reader, stdout, stderr io.Writer, stats *netShieldStats) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), maxIPCPayload)
	for scanner.Scan() {
		line := scanner.Text()
		if stats != nil && stats.record(line) {
			continue
		}
		switch classifyLogLine(line) {
		case sinkStdout:
			io.WriteString(stdout, line+"\n")
		case sinkStderr:
			io.WriteString(stderr, line+"\n")
		}
	}
}

// logRouter replaces os.Stderr with a pipe. It has to be installed before the
// box is created, because sing-box picks its writer at creation time.
type logRouter struct {
	writer   *os.File
	original *os.File
	done     chan struct{}
}

func routeLogs() (*logRouter, error) {
	reader, writer, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	stdout, stderr := os.Stdout, os.Stderr
	router := &logRouter{writer: writer, original: stderr, done: make(chan struct{})}
	os.Stderr = writer
	go func() {
		defer close(router.done)
		defer reader.Close()
		pumpLogs(reader, stdout, stderr, blockStats)
	}()
	return router, nil
}

// Close flushes everything written so far. Call it before the process exits.
func (r *logRouter) Close() {
	os.Stderr = r.original
	r.writer.Close()
	<-r.done
}
