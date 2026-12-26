"""Connect, disconnect, and status commands."""

import os
import platform
import sys

from pvpn_cli.database import Database
from pvpn_cli.vpn import ProtonVpnApi

from pvpn_cli.cli.colors import Colors
from pvpn_cli.cli.config import get_config_dir, get_engine_path
from pvpn_cli.cli.elevation import elevate_command_linux, elevate_if_needed_windows
from pvpn_cli.cli.commands.split_tunnel import get_split_tunnel_config


def do_status():
    db = Database()
    session = db.get_session()
    print("=== PVPN CLI Status ===")
    
    print(f"[System] OS:      {platform.system()} {platform.release()}")
    
    routing_file = os.path.join(get_config_dir(), "routing_state.json")
    vpn_running = False
    vpn_ip = "Unknown"
    
    if os.path.exists(routing_file):
        try:
            import json
            with open(routing_file, "r") as f:
                state = json.load(f)
            vpn_ip = state.get("vpn_ip", "Unknown")
        except Exception:
            pass
            
    engine_name = "pvpn-engine.exe" if platform.system() == "Windows" else "pvpn-engine"
    if platform.system() == "Windows":
        try:
            import psutil
            vpn_running = any(proc.info['name'] and engine_name.lower() in proc.info['name'].lower() 
                              for proc in psutil.process_iter(['name']))
        except Exception:
            pass
    else:
        try:
            import subprocess
            vpn_running = subprocess.run(["pgrep", "-f", engine_name], capture_output=True).returncode == 0
        except Exception:
            pass

    daemon_pid = os.path.join(get_config_dir(), "daemon.pid")
    daemon_running = False
    if os.path.exists(daemon_pid):
        try:
            with open(daemon_pid, "r") as f:
                pid = int(f.read().strip())
            if platform.system() == "Windows":
                import psutil
                try:
                    p = psutil.Process(pid)
                    daemon_running = p.is_running() and any(x in p.name().lower() for x in ("pvpn", "python"))
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    daemon_running = False
            else:
                os.kill(pid, 0)
                daemon_running = True
        except Exception:
            pass

    if vpn_running:
        active_server = db.get_setting("active_server_name", "Unknown")
        print(f"[VPN]    State:   CONNECTED (Server: {active_server} | IP: {vpn_ip})")
        # Only the address answered without a tunnel is real; nothing is
        # requested here, so no service the user did not allow is contacted.
        from pvpn_cli import ip_lookup
        cached = ip_lookup.cached_real_location(db)
        if cached:
            country = f" ({cached[1]})" if cached[1] else ""
            print(f"[VPN]    Real IP: {cached[0]}{country}")
        elif not ip_lookup.enabled_ids(db):
            print("[VPN]    Real IP: IP address services are disabled")
        else:
            print("[VPN]    Real IP: Unknown")
    else:
        if os.path.exists(routing_file):
            print("[VPN]    State:   CRASHED (Or disconnected uncleanly)")
        else:
            print("[VPN]    State:   DISCONNECTED")
        
    if daemon_running:
        print("[Daemon] State:   RUNNING")
    else:
        print("[Daemon] State:   STOPPED")
        if os.path.exists(daemon_pid):
            try:
                os.remove(daemon_pid)
            except Exception:
                pass
    
    if session and session.get("access_token"):
        print("[Auth]   Status:  LOGGED IN")
        print(f"[Auth]   UID:     {session.get('uid', 'N/A')}")
        api = ProtonVpnApi()
        try:
            tier = api.get_max_tier()
            print(f"[Auth]   Tier:    {tier} (0=Free, 1=Basic, 2=Plus/Visionary)")
        except Exception:
            print("[Auth]   Tier:    Unknown (Network Error)")
    else:
        print("[Auth]   Status:  NOT LOGGED IN")
    
    from pvpn_cli import api_bypass
    print(f"[Network] Bypass: {api_bypass.describe(db)}")
    
    if session and session.get("wg_certificate"):
        import datetime
        exp = session.get("cert_expires_at")
        if exp:
            dt = datetime.datetime.fromtimestamp(exp).strftime('%Y-%m-%d %H:%M:%S')
            print(f"[Cert]   Status:  Registered (Expires: {dt})")
        else:
            print("[Cert]   Status:  Registered")
    else:
        print("[Cert]   Status:  Not Registered")
        
    from pvpn_cli.split import manager as split_manager

    split_status = split_manager.status(db=db)
    if split_status["enabled"]:
        counts = split_status["counts"]
        print(
            "[Split]  Status:  {state} ({mode} mode, LAN excluded: {lan}, "
            "{apps} apps, {ips} networks, {domains} domains)".format(
                state="Active" if split_status["active"] else "Configured",
                mode=split_status["mode"],
                lan="Yes" if split_status["exclude_lan"] else "No",
                **counts,
            )
        )
        health = split_status.get("health") or {}
        if split_status["active"] and not health.get("ok", True):
            print("[Split]  Health:  degraded, run 'split-tunneling reconcile'")
    else:
        print("[Split]  Status:  Disabled")
    
    count = db.get_server_count()
    print(f"[Server] Cached:  {count} servers")
    print("============================")


def do_connect(server_name: str, awg_str: str, port=None):
    state_file = os.path.join(get_config_dir(), "routing_state.json")
    replacing = os.path.exists(state_file)
    try:
        _connect(server_name, awg_str, port)
    finally:
        # The recovery disconnect below keeps the kill switch. If the new tunnel
        # was never set up, lift it so the machine is not left offline.
        if replacing and not os.path.exists(state_file):
            _release_killswitch()


def _release_killswitch():
    import shutil
    from pvpn_cli.routing import RoutingManager

    elevate_cmd = ""
    if platform.system() != "Windows" and os.geteuid() != 0:
        elevate_cmd = "doas" if shutil.which("doas") else ("sudo" if shutil.which("sudo") else "")
    RoutingManager(elevate_cmd)._release_killswitch()


def _wait_for_usable_tunnel(db, mode):
    """The balanced and aggressive "wait for verification", for a connect from the command line."""
    from pvpn_cli import connection_health
    # The GUI runs this wait itself so that it can show the verifying state.
    if (mode not in connection_health.PROFILES or os.environ.get("PVPN_GUI_MODE") == "1"
            or not connection_health.read_behavior(db).require_verification):
        return
    print("-> Checking that the tunnel carries traffic...", flush=True)
    if not connection_health.wait_until_usable(mode):
        print("[WARNING] The usability probe timed out; keeping the established tunnel", flush=True)


def stored_awg_string(db):
    """The globally selected AmneziaWG parameters and the name of the saved config they come from."""
    mode = db.get_setting("active_awg_mode", "none")
    if mode == "custom":
        return db.get_setting("active_awg_custom_params", ""), None
    if mode == "config":
        cfg_id = db.get_setting("active_awg_config_id")
        cfg = db.get_awg_config(cfg_id) if cfg_id else None
        if cfg:
            return cfg["params"], cfg["name"]
    return "", None


def tunnel_dns(db):
    """The DNS servers of the tunnel: the "DNS =" line of the engine configuration."""
    active_dns_name = db.get_setting("active_dns_profile", "cloudflare")
    if active_dns_name == "proton":
        return "10.2.0.1"
    predefined = {
        "cloudflare": "1.1.1.1, 1.0.0.1",
        "adguard": "94.140.14.14, 94.140.15.15",
        "google": "8.8.8.8, 8.8.4.4"
    }
    if active_dns_name in predefined:
        return predefined[active_dns_name]
    import json
    try:
        custom_dns = json.loads(db.get_setting("custom_dns_profiles", "{}"))
        return custom_dns.get(active_dns_name, "10.2.0.1")
    except:
        return "10.2.0.1"


def build_tunnel_config(db, private_key, public_key, entry_ip, awg_str, port=None):
    """The [Interface]/[Peer] part of the engine configuration for one server."""
    from pvpn_cli.awg import parse_awg_string

    awg_params = parse_awg_string(awg_str) if awg_str else {}
    # Each value becomes a line of the engine configuration and must not be able to add another one.
    awg_params = {k: v for k, v in awg_params.items() if k.isprintable() and v.isprintable()}
    keepalive = awg_params.pop("Persistentkeepalive", "") or "25"
    
    config_lines = [
        "[Interface]",
        f"PrivateKey = {private_key}",
        "Address = 10.2.0.2/32"
    ]
    
    config_lines.append(f"DNS = {tunnel_dns(db)}")
    
    mtu = db.get_setting("mtu", "1280")
    if mtu:
        config_lines.append(f"MTU = {mtu}")
    
    for k, v in awg_params.items():
        config_lines.append(f"{k} = {v}")
        
    config_lines.extend([
        "",
        "[Peer]",
        f"PublicKey = {public_key}",
        f"Endpoint = {entry_ip}:{int(port) if port is not None and int(port) > 0 else (51820 if port is not None else int(db.get_setting('vpn_port', '0') or 0) or 51820)}",
        "AllowedIPs = 0.0.0.0/0",
        f"PersistentKeepalive = {keepalive}"
    ])
    
    return "\n".join(config_lines) + "\n"


def _connect(server_name: str, awg_str: str, port=None):
    db = Database()
    vpn = ProtonVpnApi()
    
    routing_file = os.path.join(get_config_dir(), "routing_state.json")
    if os.path.exists(routing_file):
        print(f"{Colors.WARNING}-> Detecting previous crash state. Attempting auto-recovery before connecting...{Colors.ENDC}")
        # An enabled kill switch stays up while the tunnel is replaced;
        # start_vpn() installs the rules for the new server.
        do_disconnect(exit_on_success=False,
                      keep_killswitch=db.get_setting("kill_switch", "false") == "true")
    
    server_json = vpn.get_server_by_name(server_name)
    if not server_json:
        print(f"[ERROR] Server '{server_name}' not found in local cache. Run 'fetch-servers' first.")
        sys.exit(1)

    # Extract real name (in case server_name was an ID from GUI)
    server_name = server_json.get("Name", server_name)

    servers_list = server_json.get("Servers", [])
    if not servers_list:
        print("[ERROR] No physical nodes found for this logical server.")
        sys.exit(1)
        
    node = servers_list[0]
    entry_ip = node.get("EntryIP")
    public_key = node.get("X25519PublicKey")
    
    if not entry_ip or not public_key:
        print("[ERROR] Missing IP or PublicKey in server response.")
        sys.exit(1)
        
    session = db.get_session()
    if not session:
        print("[ERROR] No active session. Run guest login.")
        sys.exit(1)
        
    private_key = session.get("wg_private_key")
    if not private_key:
        print("[ERROR] No VPN private key found. Run 'register-cert' first.")
        sys.exit(1)
        
    # "off" is an explicit API/profile override. An empty value keeps the
    # existing global-setting fallback for backwards compatibility.
    awg_explicitly_disabled = awg_str == "off"
    final_awg_str = "" if awg_explicitly_disabled else awg_str
    if not final_awg_str and not awg_explicitly_disabled:
        final_awg_str, config_name = stored_awg_string(db)
        if config_name:
            print(f"-> Using AWG Config: {Colors.OKCYAN}{config_name}{Colors.ENDC}")

    # Behind a proxy chain the endpoint takes its own AmneziaWG copy (AmneziaVpnManager.kt), whatever the
    # direct mode or a profile asks for.
    from pvpn_cli import chain_awg
    chain_endpoint_awg = chain_awg.endpoint_uses_awg(db)
    if chain_endpoint_awg:
        final_awg_str = chain_awg.load(db)["params"]
        print("-> Using the AmneziaWG parameters of the proxy chain endpoint")
    elif final_awg_str and not awg_str:
        print(f"-> Using stored AWG parameters: {final_awg_str}")
    elif awg_str:
        print(f"-> Using manually provided AWG parameters: {awg_str}")

    config = build_tunnel_config(db, private_key, public_key, entry_ip, final_awg_str, port)
    dns_ips = tunnel_dns(db)
    
    # NetShield: the engine rejects DNS queries listed in these rule sets.
    from pvpn_cli import netshield
    netshield_sets = netshield.active_rule_sets(db)
    config += netshield.engine_section(netshield_sets)
    if netshield.is_enabled(db):
        if netshield_sets:
            print(f"-> NetShield active: {', '.join(category for category, _ in netshield_sets)}")
        else:
            print("[WARNING] NetShield is on, but no filter lists are downloaded yet. Run 'netshield update'.")

    # Split tunneling domain rules (*.ru, *.рф): the engine matches the name it
    # sniffs from each connection and routes it, like the Android client.
    try:
        from pvpn_cli.split import manager as split_manager
        split_section, split_warnings = split_manager.engine_section(db)
    except Exception as exc:
        split_section, split_warnings = "", [f"Split tunneling domain rules are not applied: {exc}"]
    config += split_section
    if split_section:
        print("-> Split tunneling: domain rules are matched by the engine")
    for warning in split_warnings:
        print(f"[WARNING] {warning}")

    # Proxy chain: the tunnel reaches the Proton server through these proxies,
    # so the machine itself only talks to the last one.
    from pvpn_cli import proxy_chain
    route_ip = entry_ip
    chain_hops = []
    if proxy_chain.is_enabled(db):
        try:
            chain_section, route_ip, chain_hops = proxy_chain.prepare(
                proxy_chain.load_hops(db), get_engine_path()
            )
        except proxy_chain.ProxyChainError as exc:
            print(f"[ERROR] Proxy chain: {exc}")
            sys.exit(1)
        config += chain_section
        if chain_endpoint_awg:
            config += "EndpointObfuscation = true\n"
        names = " -> ".join(hop.get("name") or hop.get("server", "?") for hop in chain_hops)
        print(f"-> Proxy chain: Proton -> {names} (direct to {route_ip})")

    # Add delimiter to config for safety
    config += "---END---\n"
    
    config_dir = get_config_dir()
    config_path = os.path.join(config_dir, "connection.conf")
    from pvpn_cli.routing import open_regular_no_follow
    with open_regular_no_follow(
        config_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, "w"
    ) as f:
        f.write(config)
    print(f"-> Saved AWG configuration to {config_path}")
    
    engine_path = get_engine_path()
    if not os.path.exists(engine_path):
        print(f"[ERROR] Engine binary not found at {engine_path}. Ensure it is compiled.")
        sys.exit(1)
        
    import shutil
    
    is_windows = platform.system() == "Windows"
    service_child = os.environ.get("PVPN_SERVICE_CHILD") == "1"
    elevate_cmd = ""
    
    if is_windows:
        args = ["connect", server_name]
        if awg_str:
            args.append(f"awg={awg_str}")
        if port is not None:
            args.append(f"--port={port}")
        elevate_if_needed_windows(args)
    else:
        if os.geteuid() != 0 and not service_child:
            args = ["connect", server_name]
            if awg_str:
                args.append(f"awg={awg_str}")
            if port is not None:
                args.append(f"--port={port}")
            if elevate_command_linux(args):
                return

            # If elevate_command_linux failed to return but didn't exit,
            # we need to know what to use for routing commands
            elevate_cmd = "doas" if shutil.which("doas") else ("sudo" if shutil.which("sudo") else "")
        else:
            # We are already root (e.g. via run0 or manual sudo)
            elevate_cmd = ""

        if elevate_cmd:
            print(f"-> You may be prompted for your password by {elevate_cmd}.")
        
    print(f"-> Starting VPN connection to {server_name} ({entry_ip})...")
    
    log_path = os.path.join(config_dir, "awg.log")
    
    from pvpn_cli.routing import RoutingManager
    rm = RoutingManager(elevate_cmd)

    # Preflight: the last hop of a proxy chain is the only one this machine talks to.
    # A kill switch still up from the replaced tunnel would block the check itself.
    from pvpn_cli import connection_health, killswitch
    if chain_hops and not killswitch.is_engaged(rm._elevate):
        if not connection_health.proxy_is_reachable(chain_hops[-1], route_ip):
            if connection_health.read_behavior(db).require_preflight:
                print(f"[ERROR] Preflight failed: the proxy {route_ip} is unreachable")
                sys.exit(1)
            print(f"[WARNING] Preflight: the proxy {route_ip} is unreachable; connecting anyway")
        
    db.set_setting("active_server_name", server_name)
    db.set_setting("current_real_ip", "")

    # Read user-owned configuration once, before any privileged work starts.
    prepared_split_cfg = rm._get_split_config()
    prepared_allow_lan = db.get_setting("allow_lan", "false") == "true"
    prepared_kill_switch = db.get_setting("kill_switch", "false") == "true"

    from pvpn_cli.handshake import (
        MAX_CONNECT_ATTEMPTS,
        MODE_HANDSHAKE,
        count_handshake_events,
        nudge_tunnel,
        read_settings,
        reset_log,
        wait_for_handshake,
    )

    verification_mode, handshake_timeout = read_settings(db)

    try:
        for attempt in range(1, MAX_CONNECT_ATTEMPTS + 1):
            # The engine truncates awg.log when it starts, so the handshakes of
            # the previous tunnel are gone by the time we would count them.
            # Empty the log ourselves and treat every response found afterwards
            # as proof of this tunnel; counting a baseline instead hides the new
            # handshake whenever the old log held exactly as many responses as
            # the new tunnel answers.
            if reset_log(log_path):
                baseline_successes = 0
            else:
                baseline_successes = count_handshake_events(log_path).successes
            rm.start_vpn(
                vpn_ip=route_ip,
                engine_path=engine_path,
                config_path=config_path,
                log_path=log_path,
                dns_ips=dns_ips,
                split_cfg=prepared_split_cfg,
                db_allow_lan=prepared_allow_lan,
                kill_switch=prepared_kill_switch,
            )

            if verification_mode != MODE_HANDSHAKE:
                break

            print(f"-> Waiting up to {handshake_timeout}s for the AmneziaWG handshake...", flush=True)
            # Include-mode split tunneling leaves the tunnel idle, and an idle
            # tunnel never starts a handshake on its own.
            if wait_for_handshake(log_path, handshake_timeout, baseline_successes,
                                  nudge=lambda: nudge_tunnel(dns_ips)):
                print(f"{Colors.OKGREEN}-> Handshake confirmed. The tunnel is verified.{Colors.ENDC}", flush=True)
                break

            print(
                f"{Colors.WARNING}[WARNING] No handshake response within {handshake_timeout}s "
                f"(attempt {attempt}/{MAX_CONNECT_ATTEMPTS}).{Colors.ENDC}",
                flush=True,
            )
            # Keep the kill switch across retries. The last failure lifts it so
            # a failed connect never leaves the machine offline without a tunnel.
            do_disconnect(
                exit_on_success=False,
                keep_killswitch=attempt < MAX_CONNECT_ATTEMPTS,
            )
            if attempt == MAX_CONNECT_ATTEMPTS:
                print(
                    "[ERROR] The server never answered a handshake. "
                    "Try another server, port, or AmneziaWG profile.",
                    flush=True,
                )
                sys.exit(1)
            print("-> Reconnecting to the same server...", flush=True)

        _wait_for_usable_tunnel(db, verification_mode)

        if is_windows:
            try:
                from pvpn_cli.watchdog import Watchdog
                Watchdog().install_if_needed()
            except Exception as e:
                print(f"[WARNING] Failed to install watchdog: {e}")
    except KeyboardInterrupt:
        print("\nCancelled.")
        sys.exit(0)


def do_disconnect(exit_on_success=True, keep_killswitch=False):
    import subprocess
    import shutil

    is_windows = platform.system() == "Windows"
    elevate_cmd = ""

    if is_windows:
        elevate_if_needed_windows(["disconnect"], exit_on_success=exit_on_success)
    else:
        if os.geteuid() != 0:
            if elevate_command_linux(["disconnect"]):
                return
            elevate_cmd = "doas" if shutil.which("doas") else ("sudo" if shutil.which("sudo") else "")
        else:
            # Already root
            elevate_cmd = ""
    
    print("-> Disconnecting VPN...", flush=True)
    from pvpn_cli.routing import RoutingManager, get_config_dir
    print(f"-> Config dir is {get_config_dir()}", flush=True)
    uid = os.geteuid() if hasattr(os, 'geteuid') else 'N/A'
    print(f"-> UID is {uid}, SUDO_USER is {os.environ.get('SUDO_USER')}", flush=True)
    RoutingManager(elevate_cmd).teardown_routing(keep_killswitch=keep_killswitch)
    
    import socket
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.0)
        s.connect(("127.0.0.1", 34116))
        s.sendall(b"DISCONNECT\n")
        s.shutdown(socket.SHUT_WR)
        s.recv(1024)
        s.close()
        print("-> IPC disconnect sent.", flush=True)
    except Exception as e:
        print(f"-> IPC failed: {e}", flush=True)
        # Fallback if engine is unresponsive
        if is_windows:
            subprocess.run(["taskkill", "/F", "/IM", "pvpn-engine.exe"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=0x08000000)
        else:
            pkill_cmd = ["pkill", "-f", "pvpn-engine"]
            if elevate_cmd:
                pkill_cmd = [elevate_cmd] + pkill_cmd
            subprocess.run(pkill_cmd)
            
    print("-> VPN disconnected.", flush=True)


def do_killswitch(value):
    """Apply the kill switch setting to the running tunnel right away (Linux only)."""
    import shutil

    value = (value or "").strip().lower()
    if value not in ("on", "off"):
        print("[ERROR] Use 'killswitch on' or 'killswitch off'.")
        sys.exit(2)
    if platform.system() != "Linux":
        print("[WARNING] The kill switch is only available on Linux.")
        return

    if os.geteuid() != 0:
        # The setting lives in the user's database. Store it before elevating so
        # the root child never has to write user-owned files.
        from pvpn_cli.database import Database

        Database().set_setting("kill_switch", "true" if value == "on" else "false")
        if elevate_command_linux(["killswitch", value]):
            return
        elevate_cmd = "doas" if shutil.which("doas") else ("sudo" if shutil.which("sudo") else "")
    else:
        elevate_cmd = ""

    from pvpn_cli import killswitch
    from pvpn_cli.routing import RoutingManager

    rm = RoutingManager(elevate_cmd)
    if value == "off":
        if killswitch.release(rm._elevate):
            print("-> Kill switch released. Traffic outside the VPN is allowed again.", flush=True)
        else:
            print("-> Kill switch is not active.", flush=True)
        return

    state = rm.load_state()
    if not state or not state.get("vpn_ip") or state.get("os") == "win32":
        print("-> Kill switch is enabled and will engage on the next connection.", flush=True)
        return
    if not state.get("split_routes_all", True):
        print("[WARNING] Kill switch is not applied in split tunneling include mode.", flush=True)
        return
    try:
        # Every value from the state file is validated again by build_ruleset.
        killswitch.engage(
            state.get("tun_iface") or "awg0",
            [state["vpn_ip"]],
            allow_lan=bool(state.get("exclude_lan")),
            bypass_ips=state.get("ips") or [],
            elevate=rm._elevate,
        )
    except killswitch.KillSwitchError as exc:
        print(f"[ERROR] Kill switch could not be enabled: {exc}", flush=True)
        sys.exit(1)
    print("-> Kill switch engaged: traffic outside the tunnel is blocked.", flush=True)
