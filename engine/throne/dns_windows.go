//go:build windows

package main

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"ThroneCore/cmd/pvpn-engine/wfp"

	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// setupDNSFirewall blocks DNS outside the tunnel with WFP, as the old engine
// did. sing-tun creates the Wintun adapter itself, so its LUID is looked up by
// interface name instead of being taken from the device.
func setupDNSFirewall(ifaceName string, dnsList string) {
	var iface *net.Interface
	var err error
	// Windows can take a moment to publish a fresh adapter.
	for i := 0; i < 20; i++ {
		if iface, err = net.InterfaceByName(ifaceName); err == nil {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "[Engine] [WARNING] Cannot find adapter %s for the WFP DNS block: %v\n", ifaceName, err)
		return
	}
	luid, err := winipcfg.LUIDFromIndex(uint32(iface.Index))
	if err != nil {
		fmt.Fprintf(os.Stderr, "[Engine] [WARNING] Cannot get the LUID of %s: %v\n", ifaceName, err)
		return
	}

	var dnsAddrs []netip.Addr
	for _, ipStr := range strings.Split(dnsList, ",") {
		if addr, err := netip.ParseAddr(strings.TrimSpace(ipStr)); err == nil {
			dnsAddrs = append(dnsAddrs, addr)
		}
	}

	fmt.Fprintf(os.Stderr, "[Engine] Enabling WFP Stateless DNS Block for TUN LUID %d...\n", uint64(luid))
	if err := wfp.BlockDNS(uint64(luid), dnsAddrs); err != nil {
		fmt.Fprintf(os.Stderr, "[Engine] [WARNING] Failed to enable WFP DNS block: %v\n", err)
		return
	}
	fmt.Fprintf(os.Stderr, "[Engine] WFP Stateless DNS Block is ACTIVE. Allowed DNS: %v\n", dnsAddrs)
}
