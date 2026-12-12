//go:build !windows

package main

// setupDNSFirewall is not needed outside Windows: routing.py handles DNS with
// the routing table and cgroups.
func setupDNSFirewall(ifaceName string, dnsList string) {}
