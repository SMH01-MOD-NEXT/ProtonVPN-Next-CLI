# TASK PLAN: Throne core as the VPN engine

Goal: replace the standalone amneziawg-go engine with Throne's core (its sing-box fork plus Xray). This keeps every protocol Throne supports, which custom configs will need, and gives one routing engine to build local features on, such as NetShield.

## Step 1: engine swap (this change)
- [x] Clone Throne and study the core: ThroneCore module, sing-box fork with `amnezia_wg`, boxmain, Xray stack
- [x] Add Throne as a git submodule at `third_party/Throne`, pinned to a commit
- [x] New engine `engine/throne/` is built inside the ThroneCore module through `go build -overlay` (`scripts/engine-go.sh`), so it can use Throne's internal packages without patching the submodule
  - [x] Same command line as before (`-if -addr -dns -mtu`), config on stdin up to `---END---`, IPC on 127.0.0.1:34116 (`DISCONNECT` / new config); a failed reload brings the previous config back
  - [x] WireGuard/AWG ini to sing-box JSON: tun inbound (name, address, MTU, no auto_route, routes stay with routing.py) and a wireguard endpoint with `amnezia_wg` (Jc..Jmax, S1-S4, H1-H4, I1-I5)
  - [x] A config that starts with `{` is passed through unchanged as a full sing-box config (groundwork for custom configs)
  - [x] Windows: keep the WFP DNS block, find the adapter LUID by name
  - [x] Logs: WireGuard handshake lines go to stdout (awg.log, read by handshake.py), errors to stderr (client.log); per-connection lines with destinations are dropped
- [x] Tests
  - [x] Unit: ini to JSON conversion, AWG fields, MTU bounds, keepalive, IPv6 allowed IPs, raw JSON passthrough, config accepted by the sing-box option parser, log routing
  - [x] End to end without root: AWG and plain WireGuard server and client in sing-box, traffic through the tunnel; mismatched AWG headers must not connect
- [x] Makefile (`build`, `build-windows`, `build-linux-bin`, new `engine-test`), Dockerfile.windows, Woodpecker CI (recursive clone, test step), flake.nix (submodule, proxyVendor)
- [x] Linux and Windows engine builds
- [ ] Live check on Linux and Windows: connect through the CLI, handshake, traffic (needs root, done by the user)
- [x] Remove the old amneziawg-go engine sources; `engine/go.mod` now only serves splitter/ and wfp/

## Later
- Xray-based protocols in custom configs (the Xray stack is already linked in, it needs a config format from the CLI)
- NetShield and other local filtering as sing-box rules
- Android: move to the same core
