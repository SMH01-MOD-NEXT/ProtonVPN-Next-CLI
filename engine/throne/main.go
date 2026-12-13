// pvpn-engine runs the VPN tunnel on Throne's core (its sing-box fork).
//
// It is compiled inside the ThroneCore module with `go build -overlay` (see
// scripts/engine-go.sh), so it can use Throne's internal packages while the
// Throne submodule stays unpatched. The command line, the stdin protocol and
// the IPC port match the old amneziawg-go engine, so the CLI did not change.
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"ThroneCore/internal/boxmain"
	"ThroneCore/internal/xray"

	"github.com/xtls/xray-core/core"
)

const (
	ipcAddress     = "127.0.0.1:34116"
	configEnd      = "---END---"
	closeTimeout   = 2 * time.Second
	maxIPCPayload  = 1 << 20
	exitBadConfig  = 6
	exitStartError = 2
)

// engine owns the running sing-box instance and, for a proxy chain with Xray
// hops, the Xray instance behind it.
type engine struct {
	mu     sync.Mutex
	box    *boxmain.Box
	cancel context.CancelFunc
	xray   *core.Instance
	setup  *engineSetup
}

func noPrepare(*core.Instance) error { return nil }

func (e *engine) startLocked(setup *engineSetup) error {
	// Xray first: its SOCKS inbounds must listen before sing-box dials them.
	var xrayInstance *core.Instance
	if setup.Xray != "" {
		instance, err := xray.StartInstance(setup.Xray, noPrepare)
		if err != nil {
			return fmt.Errorf("starting Xray for the proxy chain: %w", err)
		}
		xrayInstance = instance
	}
	instance, cancel, err := boxmain.Create(setup.Box, nil)
	if err != nil {
		if xrayInstance != nil {
			_ = xrayInstance.Close()
		}
		return err
	}
	e.box, e.cancel, e.xray, e.setup = instance, cancel, xrayInstance, setup
	return nil
}

func (e *engine) stopLocked() {
	if e.box != nil {
		e.box.CloseWithTimeout(e.cancel, closeTimeout, func(v ...any) {
			fmt.Fprintln(os.Stderr, append([]any{"[Engine]"}, v...)...)
		}, true)
		e.box, e.cancel = nil, nil
	}
	if e.xray != nil {
		_ = e.xray.Close()
		e.xray = nil
	}
}

func (e *engine) Start(setup *engineSetup) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.startLocked(setup)
}

func (e *engine) Stop() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stopLocked()
}

// Reload swaps the config. The tun device is recreated with the box, and if
// the new config fails the previous one is brought back so the tunnel and the
// routes that point at it keep working.
func (e *engine) Reload(setup *engineSetup) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	previous := e.setup
	e.stopLocked()
	err := e.startLocked(setup)
	if err == nil {
		return nil
	}
	if previous != nil {
		if restoreErr := e.startLocked(previous); restoreErr != nil {
			return fmt.Errorf("%v; restoring the previous config also failed: %v", err, restoreErr)
		}
	}
	return err
}

func readConfig(r io.Reader) string {
	var builder strings.Builder
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), maxIPCPayload)
	for scanner.Scan() {
		line := scanner.Text()
		if line == configEnd {
			break
		}
		builder.WriteString(line + "\n")
	}
	return builder.String()
}

// serveIPC keeps the old engine protocol: one connection carries either
// DISCONNECT or a whole new config, and gets OK or ERROR back.
func serveIPC(e *engine, opts engineOptions, quit chan<- os.Signal) {
	listener, err := net.Listen("tcp", ipcAddress)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to listen on IPC port: %v\n", err)
		return
	}
	defer listener.Close()
	for {
		conn, err := listener.Accept()
		if err != nil {
			continue
		}
		go func(conn net.Conn) {
			defer conn.Close()
			data, err := io.ReadAll(io.LimitReader(conn, maxIPCPayload))
			if err != nil {
				return
			}
			payload := string(data)
			if strings.TrimSpace(payload) == "STATS" {
				conn.Write(blockStats.statsReply())
				return
			}
			if strings.TrimSpace(payload) == "DISCONNECT" {
				fmt.Fprintf(os.Stderr, "[Engine] Disconnect requested via IPC.\n")
				conn.Write([]byte("OK\n"))
				quit <- syscall.SIGTERM
				return
			}
			setup, err := buildEngineSetup(strings.TrimSuffix(strings.TrimSpace(payload), configEnd), opts)
			if err == nil {
				err = e.Reload(setup)
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "IPC config update failed: %v\n", err)
				conn.Write([]byte("ERROR: " + err.Error() + "\n"))
				return
			}
			blockStats.reset()
			fmt.Fprintf(os.Stderr, "[Engine] Configuration updated via IPC. Interface UP.\n")
			conn.Write([]byte("OK\n"))
		}(conn)
	}
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "parse-links" {
		os.Exit(runParseLinks(os.Stdin, os.Stdout))
	}
	ifaceName := flag.String("if", "awg0", "Interface name")
	addr := flag.String("addr", "10.2.0.2/32", "Local IP address with CIDR")
	dnsServers := flag.String("dns", "", "Comma-separated tunnel DNS servers; DNS queries that enter the tun are answered through them")
	mtu := flag.Int("mtu", 1280, "Interface MTU")
	flag.Parse()

	log.SetOutput(os.Stderr)
	boxmain.DisableColor()

	opts := engineOptions{InterfaceName: *ifaceName, Address: *addr, MTU: *mtu, DNS: parseDNSList(*dnsServers)}
	setup, err := buildEngineSetup(readConfig(os.Stdin), opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to read tunnel config: %v\n", err)
		os.Exit(exitBadConfig)
	}

	fmt.Fprintf(os.Stderr, "[Engine] Starting Throne core for %s (%s, MTU %d)...\n", *ifaceName, *addr, *mtu)
	router, err := routeLogs()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to set up logging: %v\n", err)
		os.Exit(exitStartError)
	}
	log.SetOutput(os.Stderr)
	e := &engine{}
	if err := e.Start(setup); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to start the tunnel: %v\n", err)
		router.Close()
		os.Exit(exitStartError)
	}
	fmt.Fprintf(os.Stderr, "[Engine] VPN Tunnel is UP and running.\n")
	setupDNSFirewall(*ifaceName, *dnsServers)

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGTERM, syscall.SIGINT)
	go serveIPC(e, opts, quit)

	<-quit
	fmt.Fprintf(os.Stderr, "[Engine] Shutting down VPN helper...\n")
	e.Stop()
	router.Close()
}
