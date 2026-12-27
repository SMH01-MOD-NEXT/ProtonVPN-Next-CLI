import errno
import os
import re
import sys
import locale
import threading
import json
import shutil
import subprocess
import time
import traceback
import urllib.request
from flask import Flask, request, jsonify, Response
from flask_cors import CORS
from werkzeug.exceptions import HTTPException
from pvpn_cli.database import Database
from pvpn_cli.engine_settings import (
    GUI_DNS_PROFILE, PREDEFINED_DNS, current_custom_dns, current_obfuscation,
    is_denied_resolver, load_custom_dns_profiles, sync_dns_to_engine, sync_obfuscation_to_engine,
)
from pvpn_cli import api_bypass
from pvpn_cli.ai import routes as ai_routes
from pvpn_cli import backup
from pvpn_cli import byedpi
from pvpn_cli import byedpi_tester
from pvpn_cli import connection_health
from pvpn_cli import country_spoof
from pvpn_cli import debug_routes
from pvpn_cli import netshield
from pvpn_cli import ip_lookup
from pvpn_cli import ip_rotation
from pvpn_cli import update_check
from pvpn_cli.dns_providers import PROVIDERS as DNS_PROVIDERS, PROVIDER_IDS as DNS_PROVIDER_IDS
from pvpn_cli.region import get_country_from_locale, get_country_from_timezone, is_russian_region
from pvpn_cli.auth import ProtonAuthApi
from pvpn_cli.vpn import ProtonVpnApi
from pvpn_cli.profiles import ProfileService, ProfileValidationError
from pvpn_cli.sentry import (
    CONSENT_DEFAULTS, init_sentry, capture_exception, load_consent, record_count, record_outcome,
)

# Initialize Sentry
init_sentry()

app = Flask(__name__)
CORS(app)

global_api_token = None
# Set by --debug, which only a development build of the GUI passes.
global_debug_mode = False

@app.errorhandler(Exception)
def handle_unhandled_error(e):
    # The GUI parses every response as JSON, so unhandled failures must not
    # fall back to the default HTML error page.
    if isinstance(e, HTTPException):
        return jsonify({"success": False, "error": e.description}), e.code
    # Flask skips got_request_exception once a handler is registered, so the
    # exception is forwarded to Sentry explicitly.
    capture_exception(e)
    traceback.print_exc()
    return jsonify({"success": False, "error": str(e)}), 500

@app.before_request
def check_api_token():
    if request.method == "OPTIONS":
        return
    if global_api_token:
        auth_header = request.headers.get("Authorization")
        if auth_header == f"Bearer {global_api_token}":
            return
        query_token = request.args.get("token")
        if query_token == global_api_token:
            return
        return jsonify({"success": False, "error": "Unauthorized"}), 401

app.register_blueprint(ai_routes.create_blueprint(lambda: bool(global_api_token)))

# Global location state
location_state = {
    # Where the device is seen from without a tunnel (cached between runs).
    "country_code": "",
    "real_ip": "",
    # loading | ready | unknown | disabled
    "real_location": "loading",
    # The real address was answered during this run, so it can expose a leak.
    "real_confirmed": False,
    # Address and country the selected services see through the tunnel.
    "vpn_ip": "",
    "vpn_country_code": "",
    # idle | loading | ready | unknown | disabled
    "vpn_location": "idle",
    "last_check": 0,
    "lock": threading.Lock()
}
# Set when the IP service selection changes so the tracker reacts at once.
location_wakeup = threading.Event()

# Global state for status updates
status_state = {
    "vpn_state": "UNKNOWN",
    # Server a connect is working on, so the GUI can show it before the CLI
    # stores active_server_name (Quick Connect resolves it only here).
    "connecting_server": "",
    # Database.get_data_revisions(), as last seen by data_watcher.
    "data_revisions": {},
    "subscribers": [],
    "lock": threading.Lock()
}

# How often the database is checked for writes made by another process.
DATA_WATCH_SECONDS = 1.0

# Connect/disconnect are serialized independently from the display state. The
# display state may be reconstructed from disk after a GUI restart, so it must
# never be used as a mutex.
connection_operation_lock = threading.Lock()

# Set by Disconnect while a connect holds the lock: the connect stops at its
# next checkpoint and Disconnect then tears down whatever came up.
connect_cancel = threading.Event()


class ConnectCancelled(Exception):
    pass

def routing_state_exists():
    """The CLI writes routing_state.json once it starts bringing the tunnel up."""
    try:
        from pvpn_cli.routing import get_config_dir
        return os.path.isfile(os.path.join(get_config_dir(), "routing_state.json"))
    except Exception:
        return False


def tunnel_is_active():
    """Return whether the tunnel is really usable, not just requested."""
    try:
        from pvpn_cli.routing import get_config_dir
        state_file = os.path.join(get_config_dir(), "routing_state.json")
        if not os.path.isfile(state_file):
            return False
        if sys.platform == "linux":
            # routing_state.json is written before route setup. The interface is
            # the authoritative completion signal and also survives API restarts.
            return os.path.exists("/sys/class/net/awg0")
        if sys.platform == "win32":
            import psutil
            return any("pvpn-engine" in (proc.info.get("name") or "").lower()
                       for proc in psutil.process_iter(["name"]))
        return True
    except Exception:
        return False

# Handshake verification state shared by the status endpoints and the watcher.
handshake_state = {
    "verified": False,
    "lock": threading.Lock(),
}


def awg_log_path():
    from pvpn_cli.routing import get_config_dir
    return os.path.join(get_config_dir(), "awg.log")


def handshake_verification_enabled():
    """Whether the user requires a real handshake before showing Connected."""
    from pvpn_cli.handshake import MODE_HANDSHAKE, read_settings
    try:
        mode, _timeout = read_settings()
        return mode == MODE_HANDSHAKE
    except Exception:
        return False


def tunnel_is_verified():
    """Tunnel is up and, when required, proven by an AmneziaWG handshake."""
    if not tunnel_is_active():
        return False
    if not handshake_verification_enabled():
        return True
    with handshake_state["lock"]:
        if handshake_state["verified"]:
            return True
    # The API may have been restarted while the tunnel was already verified.
    from pvpn_cli.handshake import handshake_succeeded
    if handshake_succeeded(awg_log_path()):
        with handshake_state["lock"]:
            handshake_state["verified"] = True
        return True
    return False


# Global traffic state
traffic_state = {
    "speed_rx": 0,
    "speed_tx": 0,
    "session_rx": 0,
    "session_tx": 0,
    "last_abs_rx": 0,
    "last_abs_tx": 0,
    "is_active": False
}

# Global state for login flow
login_state = {
    "thread": None,
    "status": "idle",
    "error_message": "",
    "event": threading.Event(),
    "2fa_code": "",
    "uid": ""
}

# Cache for last known status to handle DB locks
last_status_cache = {
    "data": None,
    "lock": threading.Lock()
}

REAL_LOCATION_REFRESH_SECONDS = 300
REAL_LOCATION_RETRY_SECONDS = 30
VPN_LOCATION_RETRY_SECONDS = 60


def location_tunnel_up():
    """A usable tunnel, not one that is still being brought up or torn down."""
    if status_state.get("vpn_state") in ("CONNECTING", "VERIFYING", "DISCONNECTING"):
        return False
    return tunnel_is_verified()


def active_exit_country(db):
    """Exit country of the connected server, the fallback when a service names no country."""
    name = db.get_setting("active_server_name", "")
    if not name:
        return ""
    try:
        import sqlite3
        with sqlite3.connect(db.db_path) as conn:
            row = conn.execute("SELECT raw_json FROM servers WHERE name = ? OR id = ? LIMIT 1",
                               (name, name)).fetchone()
        server = json.loads(row[0]) if row else {}
        return str(server.get("ExitCountry") or server.get("EntryCountry") or "").upper()
    except Exception:
        return ""


def set_location(**values):
    with location_state["lock"]:
        changed = any(location_state.get(key) != value for key, value in values.items())
        location_state.update(values)
    if changed:
        notify_status_change()


def reset_location(db, enabled):
    """A changed selection starts over: no answer from a service that is no longer allowed."""
    cached = ip_lookup.cached_real_location(db) if enabled else None
    set_location(
        real_ip=cached[0] if cached else "",
        country_code=cached[1] if cached else "",
        real_location=("ready" if cached else "loading") if enabled else "disabled",
        real_confirmed=False,
        vpn_ip="",
        vpn_country_code="",
        vpn_location="idle" if enabled else "disabled",
    )


def refresh_original_location(db):
    """DashboardViewModel.refreshOriginalLocation, only while no tunnel is up.

    Returns True when a service answered. A failure shows "unknown" only when
    nothing was shown yet, so a flaky network never hides a known address.
    """
    if tunnel_is_active():
        return False
    started_at = time.monotonic()
    found = ip_lookup.fetch_location(db, is_russian_region(), should_abort=tunnel_is_active)
    # The tunnel may have come up while the request was in flight.
    if tunnel_is_active():
        return False
    if not found:
        record_outcome("location_fetch", error="no service answered")
        with location_state["lock"]:
            shown = bool(location_state["real_ip"])
        if not shown:
            set_location(real_location="unknown")
        return False
    record_outcome("location_fetch", started_at=started_at)
    ip, country = found
    set_location(real_ip=ip, country_code=country, real_location="ready", real_confirmed=True,
                 last_check=time.time())
    ip_lookup.set_cached_real_location(db, ip, country)
    return True


def refresh_vpn_location(db):
    """DashboardViewModel.fetchVpnLocation: the address the selected services see now."""
    with location_state["lock"]:
        original = location_state["real_ip"] if location_state["real_confirmed"] else None
    set_location(vpn_location="loading")
    ip, country = ip_lookup.fetch_vpn_location(
        db, original, active_exit_country(db), is_russian_region(), still_connected=location_tunnel_up)
    if not location_tunnel_up():
        return False
    if ip:
        set_location(vpn_ip=ip, vpn_country_code=country, vpn_location="ready")
        return True
    set_location(vpn_ip="", vpn_country_code="", vpn_location="unknown")
    print("[WARNING] No selected IP service answered through the VPN.", flush=True)
    return False


def location_tracker():
    """Background thread for the dashboard addresses.

    Never on the critical path. Only the services enabled under IP address
    services are contacted; with none enabled nothing is requested at all.
    """
    last_enabled = None
    last_up = None
    next_real = 0.0
    next_vpn_retry = 0.0
    while True:
        try:
            db = Database()
            enabled = tuple(ip_lookup.ordered_enabled(db))
            if enabled != last_enabled:
                last_enabled = enabled
                reset_location(db, enabled)
                last_up = None
                next_real = 0.0
            up = location_tunnel_up()
            now = time.time()
            if not enabled:
                last_up = up
            elif up != last_up:
                last_up = up
                if up:
                    if not refresh_vpn_location(db):
                        next_vpn_retry = time.time() + VPN_LOCATION_RETRY_SECONDS
                else:
                    set_location(vpn_ip="", vpn_country_code="", vpn_location="idle")
                    # The address may have changed while the tunnel was up.
                    next_real = 0.0
            elif up and now >= next_vpn_retry:
                with location_state["lock"]:
                    unknown = location_state["vpn_location"] == "unknown"
                if unknown and not refresh_vpn_location(db):
                    next_vpn_retry = time.time() + VPN_LOCATION_RETRY_SECONDS
            if enabled and not tunnel_is_active() and time.time() >= next_real:
                ok = refresh_original_location(db)
                next_real = time.time() + (REAL_LOCATION_REFRESH_SECONDS if ok else REAL_LOCATION_RETRY_SECONDS)
            location_wakeup.wait(1)
            location_wakeup.clear()
        except Exception as e:
            print(f"[WARNING] Location tracker: {e}", flush=True)
            time.sleep(5)

class SudoRequiredError(Exception):
    def __init__(self, message="Sudo password is required", incorrect=False):
        super().__init__(message)
        self.incorrect = incorrect


def cli_error_line(text):
    """Return the CLI's own [ERROR] sentence, if it printed one."""
    for line in (text or "").splitlines():
        line = line.strip()
        if line.startswith("[ERROR]"):
            return line[len("[ERROR]"):].strip()
    return None


def cli_error_message(out_str, err_str, returncode):
    """One readable sentence for the GUI instead of a raw OUT/ERR dump."""
    detail = cli_error_line(out_str) or cli_error_line(err_str)
    if detail:
        return detail
    lines = [l.strip() for l in (err_str or out_str or "").splitlines() if l.strip()]
    return lines[-1] if lines else f"VPN command failed with exit code {returncode}"


def run_to_files(cmd, env, stdin_text=None):
    """Run cmd with its output in temp files instead of pipes.

    connect leaves the engine running; if it inherited a pipe, reading that
    pipe to EOF would block until the next disconnect.
    """
    import subprocess
    import tempfile
    with tempfile.TemporaryFile() as out_f, tempfile.TemporaryFile() as err_f:
        proc = subprocess.Popen(
            cmd, env=env, stdout=out_f, stderr=err_f,
            stdin=subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL,
        )
        if stdin_text is not None:
            proc.stdin.write(stdin_text.encode())
            proc.stdin.close()
        proc.wait()
        out_f.seek(0)
        err_f.seek(0)
        out = out_f.read().decode(errors="replace")
        err = err_f.read().decode(errors="replace")
    return proc.returncode, out, err

def cleanup_stale_cli_processes():
    """Kill any orphaned pvpn-next.exe processes except api-server and watchdog."""
    if sys.platform != "win32":
        return
    try:
        import psutil
        my_pid = os.getpid()
        for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
            try:
                if proc.info['name'] and 'pvpn-next' in proc.info['name'].lower():
                    if proc.info['pid'] == my_pid:
                        continue
                    cmdline = proc.info.get('cmdline') or []
                    cmdline_str = ' '.join(cmdline).lower()
                    # Keep api-server, watchdog, and daemon alive
                    if any(x in cmdline_str for x in ('api-server', '_watchdog', '_daemon')):
                        continue
                    print(f"[CLEANUP] Killing stale CLI process PID={proc.info['pid']}", flush=True)
                    proc.kill()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
    except Exception as e:
        print(f"[WARNING] Stale process cleanup failed: {e}", flush=True)

def run_cli_elevated(args, sudo_password=None):
    """
    Universal Linux Elevation Logic:
    Works on NixOS (via wrappers), Arch, Ubuntu, etc.
    """
    import sys, subprocess, os, shutil, time

    # Identify binary path safely
    binary_name = sys.argv[0]
    binary_path = binary_name

    if not os.path.isabs(binary_name) or not os.path.exists(binary_name):
        found_path = shutil.which(binary_name)
        if found_path:
            binary_path = found_path
        else:
            binary_path = os.path.abspath(binary_name)

    if getattr(sys, 'frozen', False) or os.access(binary_path, os.X_OK):
        base_cmd = [binary_path]
    else:
        base_cmd = [sys.executable, binary_path]

    from pvpn_cli.routing import get_config_dir
    config_arg = f"--config-dir={get_config_dir()}"
    # Pass GUI mode as an argument as well as an environment variable. sudo,
    # doas and run0 may sanitize the environment; argv is preserved.
    full_cmd = base_cmd + [config_arg, "--gui-mode"] + args

    if sys.platform == "linux":
        # Prefer the narrowly scoped root broker. It accepts only connect,
        # disconnect and killswitch, so the GUI never needs a reusable NOPASSWD rule.
        if args and args[0] in ("connect", "disconnect", "killswitch", "split-tunneling"):
            from pvpn_cli.privileged_service import (
                PrivilegedServiceError,
                PrivilegedServiceUnavailable,
                call_privileged_service,
            )
            try:
                return call_privileged_service(args, get_config_dir())
            except PrivilegedServiceUnavailable:
                pass  # Optional service is absent; use interactive elevation.
            except PrivilegedServiceError as exc:
                raise RuntimeError(str(exc)) from exc

        env = os.environ.copy()
        for k in ["_MEIPASS", "_MEIPASS1", "_MEIPASS2", "_MEIPASS3"]:
            env.pop(k, None)
        env["PVPN_GUI_MODE"] = "1"
        robust_path = "/run/wrappers/bin:/run/current-system/sw/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        env["PATH"] = f"{robust_path}:{env.get('PATH', '')}"

        def is_sandboxed():
            try:
                with open("/proc/self/status", "r") as f:
                    for line in f:
                        if line.startswith("NoNewPrivs:") and "1" in line:
                            return True
            except: pass
            return False

        sandboxed = is_sandboxed()
        systemd_run = shutil.which("systemd-run")

        def get_best_path(cmd):
            nix_wrapper = f"/run/wrappers/bin/{cmd}"
            if os.path.exists(nix_wrapper): return nix_wrapper
            return shutil.which(cmd)

        elevate_bin = get_best_path("doas") if shutil.which("doas") else (get_best_path("sudo") or "sudo")

        # 1. Try passwordless execution first (silent check).
        try:
            passwordless = subprocess.run(
                [elevate_bin, "-n", "true"], env=env, capture_output=True, timeout=10
            ).returncode == 0
        except Exception:
            passwordless = False
        if passwordless:
            # Wait for completion: backgrounding here caused UI state desync.
            # sudo/doas reset the environment, so PVPN_GUI_MODE is re-injected
            # inside the elevated command. Without it the CLI sees a non-tty
            # stdin, re-spawns itself in a terminal emulator and exits 0.
            rc, out, err = run_to_files([elevate_bin, "-n", "env", "PVPN_GUI_MODE=1"] + full_cmd, env)
            if rc != 0:
                raise RuntimeError(cli_error_message(out, err, rc))
            return out

        # Password is required
        if not sudo_password:
            raise SudoRequiredError("Sudo password is required")

        # 2. Sudo with password provided via UI
        sudo_bin = get_best_path("sudo") or "sudo"
        # -p "" keeps the prompt out of the output; -k makes sudo read the
        # password even with cached credentials, so it never reaches the CLI's stdin.
        launch_cmd = [sudo_bin, "-S", "-k", "-p", "", "env", "PVPN_GUI_MODE=1"] + full_cmd
        validate_cmd = [sudo_bin, "-S", "-k", "-p", "", "-v"]
        
        if sandboxed and systemd_run:
            prefix = [systemd_run, "--user", "--wait", "--quiet", "--pipe", "--property=KillMode=process"]
            for env_var in ["DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "XAUTHORITY"]:
                if env_var in os.environ: prefix.append(f"--setenv={env_var}={os.environ[env_var]}")
            prefix.append(f"--setenv=PATH={env['PATH']}")
            launch_cmd = prefix + launch_cmd
            validate_cmd = prefix + validate_cmd

        # sudo localises its messages ("Попробуйте ещё раз"), so a wrong password
        # is detected by validating it first instead of parsing that text.
        try:
            check = subprocess.run(validate_cmd, env=env, input=f"{sudo_password}\n",
                                   capture_output=True, text=True, timeout=30)
            password_ok = check.returncode == 0
        except subprocess.TimeoutExpired:
            password_ok = False
        if not password_ok:
            raise SudoRequiredError("Incorrect password", incorrect=True)

        try:
            with open("/tmp/pvpn-next-sudo.log", "a") as f:
                f.write(f"\n--- RUN CLI ELEVATED ---\nCMD: {launch_cmd}\n")
            
            import tempfile
            with tempfile.TemporaryFile() as out_f, tempfile.TemporaryFile() as err_f:
                proc = subprocess.Popen(launch_cmd, env=env, stdin=subprocess.PIPE, stdout=out_f, stderr=err_f)
                proc.stdin.write(f"{sudo_password}\n".encode())
                proc.stdin.close()
                proc.wait()
                out_f.seek(0)
                err_f.seek(0)
                outs = out_f.read()
                errs = err_f.read()
            
            out_str = outs.decode() if outs else ""
            err_str = errs.decode() if errs else ""

            with open("/tmp/pvpn-next-sudo.log", "a") as f:
                f.write(f"Return code: {proc.returncode}\nOUT: {out_str}\nERR: {err_str}\n")

            if proc.returncode != 0:
                err_lower = err_str.lower()
                if "incorrect password" in err_lower or "sorry, try again" in err_lower or "authentication failure" in err_lower:
                    raise SudoRequiredError("Incorrect password", incorrect=True)
                raise RuntimeError(cli_error_message(out_str, err_str, proc.returncode))
            
            return out_str + "\n" + err_str
        except Exception as e:
            raise e

    # Windows (UAC) — track the process and wait for it to complete
    proc = subprocess.Popen(full_cmd, creationflags=0x08000000,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        stdout, stderr = proc.communicate(timeout=120)
        out_str = stdout.decode(errors='ignore')
        err_str = stderr.decode(errors='ignore')
        if proc.returncode != 0:
            # Without this a usage error looked like a silent success and the
            # GUI could only say that the tunnel never came up.
            raise RuntimeError(cli_error_message(out_str, err_str, proc.returncode))
        return (out_str + "\n" + err_str).strip()
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        return "[ERROR] Elevated process timed out after 120s"

@app.route("/api/events")
def events():
    def stream():
        q = threading.Event()
        with status_state["lock"]:
            status_state["subscribers"].append(q)

        try:
            # Send initial status
            yield f"data: {json.dumps(get_current_status_dict())}\n\n"

            while True:
                # Wait for update
                if q.wait(timeout=30):
                    q.clear()
                    yield f"data: {json.dumps(get_current_status_dict())}\n\n"
                else:
                    # Keep-alive
                    yield ": keep-alive\n\n"
        finally:
            with status_state["lock"]:
                if q in status_state["subscribers"]:
                    status_state["subscribers"].remove(q)

    return Response(stream(), mimetype="text/event-stream")

def notify_status_change():
    with status_state["lock"]:
        for q in status_state["subscribers"]:
            q.set()

def publish_data_changes(db):
    """Wake the GUI when stored data changed. Returns True when it did.

    A CLI command run in a terminal (guest, fetch-servers, register-cert, ...) is a separate
    process: it cannot call notify_status_change(), it only leaves its writes behind.
    """
    revisions = db.get_data_revisions()
    if revisions == status_state["data_revisions"]:
        return False
    status_state["data_revisions"] = revisions
    notify_status_change()
    return True

def data_watcher():
    """Background thread: report database changes to the event stream."""
    db = Database()
    while True:
        try:
            publish_data_changes(db)
        except Exception as e:
            print(f"[WARNING] Data watcher: {e}", flush=True)
        time.sleep(DATA_WATCH_SECONDS)

def traffic_tracker():
    """Background thread in API process to track real-time traffic."""
    import psutil
    from .routing import get_config_dir
    db = Database()
    routing_file = os.path.join(db.db_path.replace("protonvpn.db", "routing_state.json"))
    iface = "awg0"

    while True:
        try:
            # Check if stats are enabled
            stats_enabled = db.get_setting("traffic_stats_enabled", "true") == "true"

            vpn_active = os.path.exists(routing_file)
            if vpn_active and stats_enabled:
                stats = psutil.net_io_counters(pernic=True)
                if iface in stats:
                    current = stats[iface]
                    rx = current.bytes_recv
                    tx = current.bytes_sent

                    if traffic_state["last_abs_rx"] > 0:
                        delta_rx = rx - traffic_state["last_abs_rx"]
                        delta_tx = tx - traffic_state["last_abs_tx"]

                        if delta_rx < 0: delta_rx = 0
                        if delta_tx < 0: delta_tx = 0

                        traffic_state["speed_rx"] = delta_rx
                        traffic_state["speed_tx"] = delta_tx
                        traffic_state["session_rx"] += delta_rx
                        traffic_state["session_tx"] += delta_tx

                        # Update historical DB
                        db.update_traffic_stats(delta_rx, delta_tx, 1)

                    traffic_state["last_abs_rx"] = rx
                    traffic_state["last_abs_tx"] = tx
                    traffic_state["is_active"] = True

                    # Force SSE update every second for live speed
                    notify_status_change()
                else:
                    traffic_state["speed_rx"] = 0
                    traffic_state["speed_tx"] = 0
            else:
                # Reset if VPN disconnected
                if traffic_state["is_active"]:
                    traffic_state["speed_rx"] = 0
                    traffic_state["speed_tx"] = 0
                    traffic_state["session_rx"] = 0
                    traffic_state["session_tx"] = 0
                    traffic_state["last_abs_rx"] = 0
                    traffic_state["last_abs_tx"] = 0
                    traffic_state["is_active"] = False
                    notify_status_change()

        except Exception:
            pass
        time.sleep(1)

def kill_switch_blocking(db, vpn_state):
    """True when the kill switch holds traffic because the tunnel is gone."""
    if sys.platform != "linux" or vpn_state in ("CONNECTING", "VERIFYING", "DISCONNECTING"):
        return False
    if db.get_setting("kill_switch", "false") != "true":
        return False
    from pvpn_cli.routing import get_config_dir
    state_file = os.path.join(get_config_dir(), "routing_state.json")
    if not os.path.isfile(state_file):
        return False
    try:
        with open(state_file, "r") as f:
            state = json.load(f)
        if isinstance(state, dict) and state.get("killswitch") is False:
            return False  # e.g. split include mode: nothing was installed
    except (OSError, ValueError):
        pass  # root-owned state file: fall back to the setting
    return not tunnel_is_active()


def get_current_status_dict():
    try:
        db = Database()
        session = db.get_session()
        logged_in = session is not None and "access_token" in session

        max_tier = 0
        if logged_in:
            try:
                max_tier = int(db.get_setting("max_tier", "0"))
            except Exception:
                max_tier = 0

        # Connected is reported only for a tunnel that is really usable: with
        # verification enabled that means a confirmed AmneziaWG handshake.
        vpn_active = tunnel_is_verified()

        # Logic for current state
        current_state = status_state["vpn_state"]
        if current_state not in ["CONNECTING", "VERIFYING", "DISCONNECTING"]:
            current_state = "CONNECTED" if vpn_active else "DISCONNECTED"

        # Fetch traffic stats
        traffic = {
            "speed_rx": traffic_state["speed_rx"],
            "speed_tx": traffic_state["speed_tx"],
            "session_rx": traffic_state["session_rx"],
            "session_tx": traffic_state["session_tx"]
        }

        historical = db.get_historical_stats()

        # Fetch location data
        with location_state["lock"]:
            location = {key: location_state[key] for key in (
                "country_code", "real_ip", "real_location", "vpn_ip", "vpn_country_code", "vpn_location")}

        status_data = {
            "logged_in": logged_in,
            "data_revisions": status_state["data_revisions"],
            "bypass": api_bypass.status_value(db),
            "bypass_enabled": api_bypass.is_enabled(db),
            "active_server": db.get_setting("active_server_name", ""),
            "connecting_server": status_state.get("connecting_server", ""),
            # Real address: only ever answered without a tunnel.
            "real_ip": location["real_ip"],
            "country_code": location["country_code"],
            "real_location": location["real_location"],
            # What the selected IP services see through the tunnel.
            "vpn_ip": location["vpn_ip"] if current_state == "CONNECTED" else "",
            "vpn_country_code": location["vpn_country_code"] if current_state == "CONNECTED" else "",
            "vpn_location": location["vpn_location"] if current_state == "CONNECTED" else "idle",
            "timezone_country_code": get_country_from_timezone(),
            "max_tier": max_tier,
            "uid": session.get("uid", "N/A") if logged_in else "N/A",
            "has_certificate": session is not None and bool(session.get("wg_private_key")),
            "vpn_state": current_state,
            "server_count": db.get_server_count(),
            "last_refresh": db.get_setting("last_server_fetch", "Never"),
            "locale": (locale.getdefaultlocale()[0] or "en_US") if hasattr(locale, 'getdefaultlocale') else "en_US",
            "traffic": traffic,
            "stats": historical,
            "traffic_stats_enabled": db.get_setting("traffic_stats_enabled", "true") == "true",
            "default_connect_strategy": db.get_setting("default_connect_strategy", "best"),
            "default_connect_server": db.get_setting("default_connect_server", ""),
            "connection_verification_mode": db.get_setting("connection_verification_mode", "handshake"),
            "handshake_timeout_seconds": db.get_setting("handshake_timeout_seconds", "5"),
            "handshake_verified": handshake_state["verified"],
            "kill_switch": db.get_setting("kill_switch", "false") == "true",
            "kill_switch_blocking": kill_switch_blocking(db, current_state),
            "netshield": netshield_status(db, current_state),
            "os": sys.platform
        }

        with last_status_cache["lock"]:
            last_status_cache["data"] = status_data

        return status_data
    except Exception as e:
        print(f"[WARNING] get_current_status_dict failed (likely DB lock): {e}", flush=True)
        with last_status_cache["lock"]:
            if last_status_cache["data"]:
                return last_status_cache["data"]
        # Fallback if no cache
        return {
            "logged_in": False,
            "vpn_state": "UNKNOWN",
            "error": "Database is temporarily busy"
        }

@app.route("/api/status", methods=["GET"])
def get_status():
    return jsonify(get_current_status_dict())

@app.route("/api/logout", methods=["POST"])
def logout():
    """Port of the Android logout row: drop the session so the GUI returns to the welcome flow."""
    state = str(get_current_status_dict().get("vpn_state", "")).upper()
    if state not in ("", "DISCONNECTED", "UNKNOWN", "ERROR"):
        # Tearing the tunnel down needs elevation, so the GUI disconnects first and retries.
        return jsonify({"success": False, "error": "Disconnect the VPN before logging out"}), 409
    db = Database()
    db.clear_session()
    with last_status_cache["lock"]:
        last_status_cache["data"] = None
    print("-> Logged out, session cleared", flush=True)
    return jsonify({"success": True})

@app.route("/api/login/guest", methods=["POST"])
def login_guest():
    api = ProtonAuthApi()
    started_at = time.monotonic()
    try:
        response = api.login_guest()
        record_outcome("login", started_at=started_at)

        # Auto-initialize session (Register cert + Fetch servers) to match CLI behavior
        try:
            db = Database()
            api_vpn = ProtonVpnApi()
            session = db.get_session()

            if session and not session.get("wg_private_key"):
                from pvpn_cli.crypto import ProtonCrypto
                wg_priv, pem_pub = ProtonCrypto.generate_vpn_keys()
                db.update_certificate(wg_priv, pem_pub, 0, 0)
                response = api_vpn.register_cert(pem_pub)
                cert_data = response.get('Certificate', pem_pub)
                exp = response.get('ExpirationTime', 0)
                ref = response.get('RefreshTime', 0)
                db.update_certificate(wg_priv, cert_data, exp, ref)
                print("-> Guest Login: Certificate registered automatically.", flush=True)

            if db.get_server_count() == 0:
                api_vpn.fetch_servers()
                api_vpn.fetch_loads()
                print("-> Guest Login: Server list fetched automatically.", flush=True)
        except Exception as init_err:
            print(f"[WARNING] Guest login post-init failed: {init_err}", flush=True)

        return jsonify({"success": True, "uid": response.get('UID')})
    except Exception as e:
        record_outcome("login", error=e)
        return jsonify({"success": False, "error": str(e)}), 400

@app.route("/api/login/anonymous", methods=["POST"])
def login_anonymous():
    return login_guest()

@app.route("/api/login", methods=["POST"])
def login_user_endpoint():
    data = request.json or {}
    username = data.get("username")
    password = data.get("password")

    if not username or not password:
        return jsonify({"success": False, "error": "Username and password required"}), 400

    global login_state
    if login_state["status"] == "running":
        return jsonify({"success": False, "error": "Login already in progress"}), 400

    login_state["status"] = "running"
    login_state["error_message"] = ""
    login_state["event"].clear()
    login_state["2fa_code"] = ""
    login_state["uid"] = ""

    def two_factor_callback():
        login_state["status"] = "2fa_required"
        login_state["event"].wait()
        return login_state["2fa_code"]

    def login_worker():
        global login_state
        api = ProtonAuthApi()
        started_at = time.monotonic()
        try:
            response = api.login_user(username, password, two_factor_callback)
            record_outcome("login", started_at=started_at)

            # Auto-initialize session
            try:
                db = Database()
                api_vpn = ProtonVpnApi()
                session = db.get_session()
                if session and not session.get("wg_private_key"):
                    from pvpn_cli.crypto import ProtonCrypto
                    wg_priv, pem_pub = ProtonCrypto.generate_vpn_keys()
                    db.update_certificate(wg_priv, pem_pub, 0, 0)
                    response = api_vpn.register_cert(pem_pub)
                    cert_data = response.get('Certificate', pem_pub)
                    exp = response.get('ExpirationTime', 0)
                    ref = response.get('RefreshTime', 0)
                    db.update_certificate(wg_priv, cert_data, exp, ref)
                if db.get_server_count() == 0:
                    api_vpn.fetch_servers()
                    api_vpn.fetch_loads()
            except Exception:
                pass

            login_state["status"] = "success"
            login_state["uid"] = response.get('UID')
        except Exception as e:
            record_outcome("login", error=e)
            login_state["status"] = "error"
            login_state["error_message"] = str(e)

    login_state["thread"] = threading.Thread(target=login_worker)
    login_state["thread"].daemon = True
    login_state["thread"].start()

    return jsonify({"success": True, "status": login_state["status"]})

@app.route("/api/trigger-captcha", methods=["POST"])
def trigger_captcha():
    # Spawns trigger-captcha without --gui so it opens a browser
    import subprocess, sys
    try:
        # We need to run the CLI script directly
        if getattr(sys, 'frozen', False):
            # PyInstaller binary
            cmd = [sys.executable, "trigger-captcha"]
        else:
            # Source script
            cmd = [sys.executable, sys.argv[0], "trigger-captcha"]
        
        # We use Popen so it runs in background and doesn't block
        subprocess.Popen(cmd)
        return jsonify({"success": True})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)})

@app.route("/api/login/status", methods=["GET"])
def get_login_status():
    global login_state
    return jsonify({
        "status": login_state["status"],
        "error": login_state["error_message"],
        "uid": login_state["uid"]
    })

@app.route("/api/login/2fa", methods=["POST"])
def submit_2fa():
    global login_state
    data = request.json or {}
    code = data.get("code")

    if login_state["status"] != "2fa_required":
        return jsonify({"success": False, "error": "Not waiting for 2FA"}), 400

    login_state["2fa_code"] = code
    login_state["status"] = "running"
    login_state["event"].set()

    return jsonify({"success": True})

@app.route("/api/servers/fetch", methods=["POST"])
def fetch_servers():
    api = ProtonVpnApi()
    data = request.get_json(silent=True) or {}

    # Priority: 1. Body param, 2. Accept-Language header, 3. System Locale
    loc = data.get("locale")
    if not loc:
        accept_lang = request.headers.get("Accept-Language", "")
        if accept_lang:
            loc = accept_lang.split(",")[0].replace("-", "_")
    if not loc:
        try:
            import locale
            loc, _ = locale.getdefaultlocale()
        except:
            loc = "en_US"

    print(f"-> Fetching full server list (Locale: {loc})...", flush=True)
    started_at = time.monotonic()
    try:
        servers = api.fetch_servers()
        if loc:
            try:
                city_names = api.fetch_locale(loc)
                if city_names and city_names.get("Code") == 1000:
                    db = Database()
                    db.update_localized_cities(city_names.get("Cities", {}))
                    db.set_setting("locale", loc)
                    print(f"-> Localized city names updated for: {loc}", flush=True)
            except Exception as le:
                print(f"[WARNING] Failed to fetch localized city names: {le}", flush=True)

        record_outcome("server_fetch", started_at=started_at)
        msg = f"[SUCCESS] Fetched {len(servers)} servers."
        print(msg, flush=True)
        return jsonify({"success": True, "count": len(servers), "message": msg})
    except Exception as e:
        record_outcome("server_fetch", error=e)
        err_msg = f"[ERROR] Failed to fetch servers: {str(e)}"
        print(err_msg, flush=True)
        return jsonify({"success": False, "error": str(e), "message": err_msg}), 400

@app.route("/api/servers/loads", methods=["POST"])
def fetch_loads():
    print("-> Updating server loads from Proton API...", flush=True)
    api = ProtonVpnApi()
    # Ensure we don't 400 on empty body
    _ = request.get_json(silent=True)
    try:
        loads = api.fetch_loads()
        msg = f"[SUCCESS] Updated loads for {len(loads)} servers."
        print(msg, flush=True)
        return jsonify({"success": True, "count": len(loads), "message": msg})
    except Exception as e:
        err_msg = f"[ERROR] Failed to fetch loads: {str(e)}"
        print(err_msg, flush=True)
        return jsonify({"success": False, "error": str(e), "message": err_msg}), 400

@app.route("/api/servers", methods=["GET"])
def get_servers():
    db = Database()
    servers = db.get_all_servers()
    return jsonify({"success": True, "servers": servers})

@app.route("/api/cert/register", methods=["POST"])
def register_cert():
    data = request.json or {}
    public_key = data.get("public_key")
    db = Database()

    extended_cert = db.get_setting("extended_cert", "false") == "true"
    mode = "persistent" if extended_cert else None

    try:
        api = ProtonVpnApi()
        wg_priv = None
        if not public_key:
            from pvpn_cli.crypto import ProtonCrypto
            wg_priv, public_key = ProtonCrypto.generate_vpn_keys()

        # The stored certificate is only replaced once the API accepted the new
        # key, otherwise a failed registration would drop a working one.
        response = api.register_cert(public_key, mode=mode)
        if wg_priv:
            cert_data = response.get('Certificate', public_key)
            exp = response.get('ExpirationTime', 0)
            ref = response.get('RefreshTime', 0)
            db.update_certificate(wg_priv, cert_data, exp, ref)
        record_outcome("cert_refresh")
        return jsonify({"success": True, "data": response})
    except ImportError as e:
        return jsonify({"success": False, "error": f"Missing dependency: {e}"}), 500
    except Exception as e:
        record_outcome("cert_refresh", error=e)
        return jsonify({"success": False, "error": str(e)}), 400

@app.route("/api/cert/info", methods=["GET"])
def get_cert_info():
    db = Database()
    session = db.get_session()
    if not session or not session.get("wg_private_key"):
        return jsonify({"success": False, "error": "No certificate found"})
        
    import hashlib
    # Compute a short ID from the public key or private key just for display
    priv_key = session.get("wg_private_key")
    cert_id = hashlib.sha256(priv_key.encode()).hexdigest()[:12].upper()
    
    expires_at = session.get("cert_expires_at", 0)
    updated_at = session.get("updated_at", "")
    from datetime import datetime
    
    if expires_at > 0:
        expires_str = datetime.fromtimestamp(expires_at).strftime('%Y-%m-%d %H:%M')
        issued_str = updated_at.split(" ")[0] if " " in updated_at else updated_at
        if not issued_str:
            issued_str = datetime.now().strftime('%Y-%m-%d')
    else:
        expires_str = "Unknown"
        issued_str = "Unknown"
        
    return jsonify({
        "success": True,
        "cert": {
            "id": cert_id,
            "issued": issued_str,
            "expires": expires_str
        }
    })


@app.route("/api/locale", methods=["GET"])
def get_locale():
    try:
        loc, _ = locale.getdefaultlocale()
        return jsonify({"locale": loc or "en_US"})
    except Exception:
        return jsonify({"locale": "en_US"})

def bypass_state_response(db, **extra):
    payload = {"success": True, "bypass": api_bypass.state(db)}
    payload.update(extra)
    return jsonify(payload)


def request_flag(value):
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


@app.route("/api/settings/bypass", methods=["GET"])
def get_bypass():
    return bypass_state_response(Database())


@app.route("/api/settings/bypass", methods=["POST"])
def set_bypass():
    """Body: {strategy?, enabled?}. Legacy clients may still send "0".."3"."""
    data = request.json or {}
    db = Database()
    try:
        if data.get("strategy") is not None:
            api_bypass.apply_choice(str(data["strategy"]), db)
        if "enabled" in data:
            api_bypass.set_enabled(request_flag(data["enabled"]), db)
    except api_bypass.BypassError as exc:
        return jsonify({"success": False, "error": str(exc), "code": exc.code}), 400
    api_bypass.sync_byedpi(db)
    if (api_bypass.is_enabled(db) and api_bypass.get_strategy(db) == api_bypass.STRATEGY_EVENT
            and not api_bypass.cached_events(db)):
        api_bypass.refresh_event_bypass_async()
    print(f"-> API Bypass changed to: {api_bypass.describe(db)}", flush=True)
    notify_status_change()
    return bypass_state_response(db, strategy=api_bypass.status_value(db))


@app.route("/api/settings/ip-lookup", methods=["GET"])
def get_ip_lookup():
    return jsonify({"success": True, "ip_lookup": ip_lookup.state(Database())})


@app.route("/api/settings/ip-lookup", methods=["POST"])
def set_ip_lookup():
    """Body: {ids: [service id], enabled: bool}. Unknown ids are ignored like on Android."""
    data = request.get_json(silent=True) or {}
    ids = data.get("ids")
    enabled = data.get("enabled")
    if (not isinstance(ids, list) or not all(isinstance(item, str) for item in ids)
            or not isinstance(enabled, bool)):
        return jsonify({"success": False, "error": "Expected ids (list of strings) and enabled (boolean)."}), 400
    db = Database()
    try:
        ip_lookup.set_enabled(db, ids, enabled)
    except Exception as exc:
        return jsonify({"success": False, "error": str(exc)}), 500
    location_wakeup.set()
    return jsonify({"success": True, "ip_lookup": ip_lookup.state(db)})


@app.route("/api/settings/bypass/proxy", methods=["POST"])
def set_bypass_proxy():
    """Body: {host?, port?, type?, username?, password?}; omitted fields are kept."""
    data = request.json or {}
    db = Database()
    try:
        api_bypass.set_proxy_settings(data.get("host"), data.get("port"), data.get("type"),
                                      data.get("username"), data.get("password"), db)
    except api_bypass.BypassError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400
    return bypass_state_response(db)


@app.route("/api/settings/bypass/byedpi", methods=["POST"])
def set_bypass_byedpi():
    """Body: {flags?, sni?}; omitted fields are kept.

    Flags that ciadpi must not get are stored too, like on Android; the state reports
    them in byedpi.error and requests then go direct.
    """
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False, "error": "Expected flags and/or sni."}), 400
    db = Database()
    try:
        byedpi.set_settings(db, data.get("flags"), data.get("sni"))
    except byedpi.ByeDpiError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400
    api_bypass.sync_byedpi(db)
    return bypass_state_response(db)


def byedpi_test_response():
    return jsonify({"success": True, "test": byedpi_tester.tester.state()})


@app.route("/api/settings/bypass/byedpi/test", methods=["GET"])
def get_byedpi_test():
    return byedpi_test_response()


@app.route("/api/settings/bypass/byedpi/test", methods=["POST"])
def start_byedpi_test():
    """Body: {mode: "fast" | "medium" | "full"}. A strategy that reaches every site is applied."""
    data = request.get_json(silent=True)
    mode = str(data.get("mode") or "fast") if isinstance(data, dict) else "fast"
    if mode not in byedpi_tester.MODES:
        return jsonify({"success": False, "error": "Unknown test mode."}), 400
    if not byedpi.is_available():
        return jsonify({"success": False, "code": "byedpi_unavailable",
                        "error": "ByeDPI is not installed: engine/ciadpi is missing"}), 400
    byedpi_tester.tester.start(Database(), mode, on_applied=notify_status_change)
    return byedpi_test_response()


@app.route("/api/settings/bypass/byedpi/test", methods=["DELETE"])
def stop_byedpi_test():
    byedpi_tester.tester.stop()
    return byedpi_test_response()


@app.route("/api/settings/bypass/event/refresh", methods=["POST"])
def refresh_bypass_event():
    """Checks the Event mirrors synchronously (at most 4 x 10 s)."""
    result = api_bypass.refresh_event_bypass(Database())
    print(f"-> Event bypass refresh: {result}", flush=True)
    db = Database()
    notify_status_change()
    return bypass_state_response(db, result=result)


@app.route("/api/settings/bypass/event/select", methods=["POST"])
def select_bypass_event():
    data = request.json or {}
    db = Database()
    if not api_bypass.select_event(str(data.get("id") or ""), db):
        return jsonify({"success": False, "error": "selection_failed",
                        "bypass": api_bypass.state(db)}), 400
    print(f"-> Event bypass selected: {db.get_setting(api_bypass.KEY_EVENT_NAME, '')}", flush=True)
    return bypass_state_response(db)

# Settings that exist on Android and are now backed by the Throne core. Values are stored as
# strings like the rest of the settings table; defaults mirror SettingsManager.kt.
# Block counts come from the engine over IPC; the GUI polls status often, so cache them briefly.
NETSHIELD_STATS_TTL_SECONDS = 2.0
netshield_stats_cache = {"lock": threading.Lock(), "at": 0.0, "counts": None}


def netshield_status(db, vpn_state):
    """NetShield summary for /api/status; stats only while a tunnel is up."""
    enabled = netshield.is_enabled(db)
    summary = {"enabled": enabled, "level": netshield.current_level(db), "stats": None}
    if not enabled or vpn_state != "CONNECTED":
        return summary
    with netshield_stats_cache["lock"]:
        now = time.monotonic()
        if now - netshield_stats_cache["at"] >= NETSHIELD_STATS_TTL_SECONDS:
            netshield_stats_cache["counts"] = netshield.engine_block_counts(timeout=0.3)
            netshield_stats_cache["at"] = now
        counts = netshield_stats_cache["counts"]
    if counts is not None:
        summary["stats"] = netshield.stats_summary(counts)
    return summary


def start_netshield_update():
    """Refresh the lists in the background; returns False when one is already running."""
    return netshield.start_background_update(Database, notify_status_change)


def netshield_response(db, status=200, **extra):
    payload = {"success": True, "netshield": netshield.state_payload(db)}
    payload.update(extra)
    return jsonify(payload), status


def netshield_error(message, status=400):
    return jsonify({"success": False, "error": message}), status


@app.route("/api/netshield", methods=["GET"])
def get_netshield():
    db = Database()
    if netshield.update_due(db):
        start_netshield_update()
    return netshield_response(db)


@app.route("/api/netshield", methods=["POST"])
def update_netshield():
    db = Database()
    data = request.json or {}
    level = None
    enabled = None
    if "level" in data:
        level = normalize_parity_value("netshield_level", data["level"])
        if level is None:
            return netshield_error("Invalid NetShield level")
    if "enabled" in data:
        enabled = normalize_parity_value("netshield_enabled", data["enabled"])
        if enabled is None:
            return netshield_error("Invalid value for enabled")
    if level is not None:
        db.set_setting(netshield.KEY_LEVEL, level)
    if enabled is not None:
        db.set_setting(netshield.KEY_ENABLED, enabled)
    print(f"-> NetShield: enabled={netshield.is_enabled(db)}, level={netshield.current_level(db)}", flush=True)
    if netshield.is_enabled(db) and netshield.needs_update(db):
        start_netshield_update()
    notify_status_change()
    return netshield_response(db, reconnect_required=tunnel_is_active())


@app.route("/api/netshield/sources", methods=["POST"])
def update_netshield_sources():
    db = Database()
    data = request.json or {}
    config = netshield.load_sources(db)
    category = str(data.get("category", "")).strip().lower()
    try:
        if data.get("reset_all") is True:
            config = netshield.empty_sources()
        elif data.get("apply_all"):
            config = netshield.apply_to_all(config, str(data["apply_all"]))
        elif data.get("reset") is True:
            config = netshield.reset_category(config, category)
        elif data.get("preset_id"):
            config = netshield.with_preset(config, category, str(data["preset_id"]))
        elif "url" in data:
            config = netshield.with_custom_url(config, category, str(data["url"]))
        else:
            return netshield_error("Nothing to change")
    except netshield.NetShieldError as exc:
        return netshield_error(str(exc))
    netshield.save_sources(db, config)
    # As on Android, a new source is downloaded right away, even while NetShield is off.
    start_netshield_update()
    return netshield_response(db)


@app.route("/api/netshield/update", methods=["POST"])
def run_netshield_update():
    db = Database()
    started = start_netshield_update()
    return netshield_response(db, 202 if started else 200, started=started)


@app.route("/api/netshield/custom", methods=["POST"])
def import_netshield_custom():
    data = request.json or {}
    replace = data.get("replace") is True
    try:
        if data.get("url"):
            count = netshield.import_custom_from_url(str(data["url"]), replace=replace)
        else:
            content = data.get("content")
            if not isinstance(content, str) or len(content) > netshield.MAX_LIST_BYTES:
                return netshield_error("Invalid list content")
            count = netshield.import_custom(content, replace=replace)
    except netshield.NetShieldError as exc:
        return netshield_error(str(exc))
    db = Database()
    return netshield_response(db, count=count, reconnect_required=netshield.is_enabled(db) and tunnel_is_active())


@app.route("/api/netshield/custom", methods=["DELETE"])
def clear_netshield_custom():
    netshield.clear_custom()
    db = Database()
    return netshield_response(db, reconnect_required=netshield.is_enabled(db) and tunnel_is_active())


ANDROID_PARITY_DEFAULTS = {
    "reconnect_hint": "true",
    "notifications_enabled": "true",
    "server_load_display_mode": "all",
    "netshield_enabled": "false",
    "netshield_level": netshield.DEFAULT_LEVEL,
    "ip_rotation_enabled": "false",
    "ip_rotation_keep_country": "true",
    ip_rotation.KEY_INTERVAL: str(ip_rotation.DEFAULT_INTERVAL_MINUTES),
    "ai_enabled": "false",
    "ota_check_frequency": "daily",
    # Encrypted DNS (DnsSettingsScreen.kt); doh.py reads both.
    "dns_provider_id": "",
    "dns_dot_fallback": "true",
    # AmneziaWG tuning mode, and whether the endpoint behind a proxy chain stays plain WireGuard.
    "obfuscation_advanced_mode": "false",
    "proxy_chain_ignore_awg": "true",
    # Connection behaviour of the balanced and aggressive verification modes.
    **connection_health.BEHAVIOR_DEFAULTS,
    # Error Reporting toggles (ErrorReportingScreen.kt).
    **{key: "true" if enabled else "false" for key, enabled in CONSENT_DEFAULTS.items()},
    # Country spoofing (CountrySpoofingScreen.kt); the code itself is validated by country_spoof.
    country_spoof.KEY_ENABLED: "false",
    country_spoof.KEY_NULL: "false",
}

# Closed value sets, so a malformed GUI request cannot store something the readers do not expect.
ANDROID_PARITY_CHOICES = {
    "server_load_display_mode": {"all", "line", "percent", "hidden"},
    "netshield_level": set(netshield.LEVELS),
    ip_rotation.KEY_INTERVAL: set(ip_rotation.INTERVAL_CHOICES),
    "ota_check_frequency": {"hourly", "daily", "weekly", "monthly", "disabled"},
    "dns_provider_id": {"", *DNS_PROVIDER_IDS},
}


def normalize_parity_value(key, value):
    """Return the stored form of an Android-parity setting, or None when the value is invalid."""
    text = str(value).strip().lower()
    if key in ANDROID_PARITY_CHOICES:
        return text if text in ANDROID_PARITY_CHOICES[key] else None
    if text in ("true", "1", "yes", "on"):
        return "true"
    if text in ("false", "0", "no", "off"):
        return "false"
    return None


@app.route("/api/settings", methods=["GET"])
def get_settings():
    from pvpn_cli.routing import split_tunneling_enabled

    db = Database()
    obfuscation_enabled, obfuscation_config = current_obfuscation(db)
    settings = {
        "protocol": "amneziawg",
        "connection_verification_mode": db.get_setting("connection_verification_mode", "handshake"),
        "handshake_timeout_seconds": db.get_setting("handshake_timeout_seconds", "5"),
        "obfuscation_enabled": obfuscation_enabled,
        "obfuscation_config": obfuscation_config,
        "split_tunneling": "true" if split_tunneling_enabled() else "false",
        "custom_dns": current_custom_dns(db),
        "kill_switch": db.get_setting("kill_switch", "false"),
        "auto_connect": db.get_setting("auto_connect", "false"),
        "spoof_country": db.get_setting("spoof_country", "false"),
        "allow_lan": db.get_setting("allow_lan", "false"),
        "vpn_port": db.get_setting("vpn_port", "0"),
        "gui_theme": db.get_setting("gui_theme", "system"),
        "traffic_stats_enabled": db.get_setting("traffic_stats_enabled", "true"),
        "default_connect_strategy": db.get_setting("default_connect_strategy", "best"),
        "default_connect_server": db.get_setting("default_connect_server", ""),
        "extended_cert": db.get_setting("extended_cert", "false")
    }
    # Keys added for parity with the Android settings screen; defaults match SettingsManager.kt.
    for key, default in ANDROID_PARITY_DEFAULTS.items():
        settings[key] = db.get_setting(key, default)
    settings[country_spoof.KEY_CODE] = country_spoof.normalize_code(db.get_setting(country_spoof.KEY_CODE, "")) or ""
    return jsonify({
        "success": True,
        "settings": settings,
        "dns_providers": [
            {"id": item.id, "name": item.display_name, "jurisdiction": item.jurisdiction}
            for item in DNS_PROVIDERS
        ],
        "dns_dot_locked_region": is_russian_region(),
    })

update_checker = update_check.UpdateChecker()


@app.route("/api/updates/check", methods=["POST"])
def check_updates():
    """Body: {version, manual?}: the GUI's own version and whether the user asked for the check."""
    data = request.get_json(silent=True)
    data = data if isinstance(data, dict) else {}
    version = data.get("version")
    if update_check.parse_version(version) is None:
        return jsonify({"success": False, "error": "Unknown application version."}), 400
    frequency = Database().get_setting("ota_check_frequency", "daily")
    try:
        update = update_checker.check(version, frequency, manual=data.get("manual") is True)
    except update_check.UpdateCheckError as exc:
        print(f"[WARNING] Update check failed: {exc}", flush=True)
        return jsonify({"success": False, "code": "update_check_failed", "error": "Could not check for updates."}), 502
    return jsonify({"success": True, "update": update})


def apply_kill_switch_now(enabled):
    """Apply the kill switch to a live or dropped tunnel. Returns a warning or None."""
    from pvpn_cli.routing import get_config_dir
    if not os.path.exists(os.path.join(get_config_dir(), "routing_state.json")):
        return None  # Nothing is running; the next connection reads the setting.
    if not connection_operation_lock.acquire(blocking=False):
        return "Kill switch will be applied after the current VPN operation"
    try:
        output = run_cli_elevated(["killswitch", "on" if enabled else "off"])
        for line in (output or "").splitlines():
            print(line, flush=True)
        return None
    except SudoRequiredError as sudo_exc:
        return "Administrator rights are required to apply the kill switch now"
    except Exception as exc:
        return f"Kill switch could not be applied: {exc}"
    finally:
        connection_operation_lock.release()
        notify_status_change()


def reload_telemetry_consent():
    try:
        load_consent(Database().get_setting)
    except Exception as exc:
        print(f"[WARNING] Telemetry stays off, its settings are unreadable: {exc}", file=sys.stderr)


@app.route("/api/settings", methods=["POST"])
def update_settings():
    db = Database()
    data = request.json or {}
    messages = []
    allowed_keys = [
        "obfuscation_enabled", "obfuscation_config",
        "split_tunneling", "custom_dns", "kill_switch", "auto_connect",
        "spoof_country", "allow_lan", "vpn_port", "gui_theme",
        "traffic_stats_enabled", "default_connect_strategy", "default_connect_server",
        "extended_cert", "connection_verification_mode", "handshake_timeout_seconds"
    ]
    from pvpn_cli.handshake import normalize_mode, normalize_timeout
    # SettingsManager.setCustomDns: Russian resolvers are refused. Checked before the loop so that a
    # rejected request changes nothing.
    if any(is_denied_resolver(part) for part in re.split(r"[,;\s]+", str(data.get("custom_dns") or ""))):
        return jsonify({"success": False, "code": "dns_resolver_denied",
                        "error": "Russian DNS resolvers are not accepted"}), 400
    # SettingsManager.setDnsOverTlsFallbackEnabled: cannot be switched off inside Russia.
    if ("dns_dot_fallback" in data and is_russian_region()
            and normalize_parity_value("dns_dot_fallback", data["dns_dot_fallback"]) == "false"):
        return jsonify({"success": False, "code": "dns_dot_locked_region",
                        "error": "DNS over TLS is required in this region"}), 400
    for key, value in data.items():
        if key == country_spoof.KEY_CODE:
            code = country_spoof.normalize_code(value)
            if code is None:
                return jsonify({"success": False, "error": f"Invalid value for {key}"}), 400
            db.set_setting(key, code)
            msg = f"-> Setting changed: {key} = {code or 'none'}"
            print(msg, flush=True)
            messages.append(msg)
            continue
        if key in ANDROID_PARITY_DEFAULTS:
            stored = normalize_parity_value(key, value)
            if stored is None:
                return jsonify({"success": False, "error": f"Invalid value for {key}"}), 400
            db.set_setting(key, stored)
            if key in CONSENT_DEFAULTS:
                reload_telemetry_consent()  # Applies at once, like Android.
            msg = f"-> Setting changed: {key} = {stored}"
            print(msg, flush=True)
            messages.append(msg)
            continue
        if key in allowed_keys:
            # Verification values come from the GUI, so clamp them exactly like the CLI does.
            if key == "connection_verification_mode":
                value = normalize_mode(value)
            elif key == "handshake_timeout_seconds":
                value = normalize_timeout(value)
            db.set_setting(key, str(value).lower() if isinstance(value, bool) else str(value))

            # Mimic CLI logging style
            msg = f"-> Setting changed: {key} = {value}"
            if key == "custom_dns":
                msg = f"-> DNS Configuration updated to: {value or 'Default'}"
            elif key == "protocol":
                msg = f"-> VPN Protocol set to: {value.upper()}"
            elif key == "vpn_port":
                msg = f"-> VPN Port set to: {value if value != '0' else 'Auto'}"
            elif key == "gui_theme":
                msg = f"-> GUI Theme saved to database: {value}"

            print(msg, flush=True)
            messages.append(msg)

    # Keep both persistence layers in sync. Older builds used the database for
    # the master switch while the new schema also records it in the JSON file.
    if "split_tunneling" in data:
        from pvpn_cli.split.model import set_master_enabled

        set_master_enabled(
            str(data["split_tunneling"]).strip().lower() == "true",
            db=db,
        )
        _reapply_split_live(messages)

    # Mirror GUI-facing keys onto the ones the connection path actually reads.
    if "obfuscation_enabled" in data or "obfuscation_config" in data:
        msg = sync_obfuscation_to_engine(db)
        print(msg, flush=True)
        messages.append(msg)
    if "custom_dns" in data:
        msg = sync_dns_to_engine(db)
        print(msg, flush=True)
        messages.append(msg)

    # The kill switch reacts immediately: turning it off has to unblock a
    # dropped tunnel, turning it on has to protect the one that is running.
    warning = None
    if "kill_switch" in data and sys.platform == "linux":
        warning = apply_kill_switch_now(db.get_setting("kill_switch", "false") == "true")
        if warning:
            print(f"[WARNING] {warning}", flush=True)
            messages.append(warning)

    if ("netshield_enabled" in data or "netshield_level" in data) and netshield.is_enabled(db):
        if netshield.needs_update(db) and start_netshield_update():
            messages.append("-> NetShield: downloading filter lists")

    response = {"success": True, "messages": messages}
    if warning:
        response["warning"] = warning
    return jsonify(response)

def load_split_config_file(config_path):
    """Deprecated: kept for callers that still read the raw file."""
    if os.path.exists(config_path):
        try:
            with open(config_path, "r") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                return loaded
        except (OSError, ValueError):
            pass
    return {}


def _split_payload():
    """Everything the GUI needs to draw the split tunneling screens."""
    from pvpn_cli.split import manager as split_manager
    from pvpn_cli.split import model as split_model

    config = split_model.load_config()
    status = split_manager.status()
    return {
        "version": config.get("version"),
        "enabled": config.get("enabled", False),
        "mode": config.get("mode"),
        "exclude_lan": config.get("exclude_lan", False),
        "items": [
            dict(item, display=split_model.display_domain(item["value"]))
            if item.get("type") == split_model.TYPE_DOMAIN
            else item
            for item in config.get("items", [])
        ],
        # Legacy shape, so an older window still renders the list correctly.
        "split_items": [
            {"type": item["type"], "value": item["value"]}
            for item in config.get("items", [])
            if item.get("enabled", True)
        ],
        "capabilities": split_manager.capabilities(),
        "status": status,
    }


@app.route("/api/settings/proxy-chain/awg", methods=["GET", "POST"])
def proxy_chain_awg_settings():
    from pvpn_cli import chain_awg
    db = Database()
    if request.method == "POST" and not chain_awg.save(db, request.get_json(silent=True)):
        return jsonify({"success": False, "error": "Invalid AmneziaWG settings"}), 400
    return jsonify({"success": True, "awg": chain_awg.load(db)})


@app.route("/api/settings/proxy-chain", methods=["GET"])
def get_proxy_chain():
    from pvpn_cli import proxy_chain
    return jsonify({"success": True, "proxy_chain": proxy_chain.state(Database())})


@app.route("/api/settings/proxy-chain", methods=["POST"])
def set_proxy_chain():
    """Body: {hops?: [proxy text], enabled?: bool}. Takes effect on the next connect."""
    from pvpn_cli import proxy_chain
    data = request.get_json(silent=True) or {}
    hops = data.get("hops")
    enabled = data.get("enabled")
    if enabled is not None and not isinstance(enabled, bool):
        return jsonify({"success": False, "error": "Expected enabled to be a boolean."}), 400
    db = Database()
    try:
        proxy_chain.save(db, hops=hops, enabled=enabled)
    except proxy_chain.ProxyChainError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400
    notify_status_change()
    return jsonify({"success": True, "proxy_chain": proxy_chain.state(db)})


@app.route("/api/settings/proxy-chain/inspect", methods=["POST"])
def inspect_proxy_chain():
    """Body: {text}. Parses one hop with the engine the tunnel runs."""
    from pvpn_cli import proxy_chain
    from pvpn_cli.cli.config import get_engine_path
    data = request.get_json(silent=True) or {}
    text = data.get("text")
    if not isinstance(text, str) or not text.strip():
        return jsonify({"success": False, "error": "Expected text."}), 400
    engine_path = get_engine_path()
    if not os.path.exists(engine_path):
        return jsonify({"success": False, "error": "The engine binary is missing."}), 500
    try:
        payload = proxy_chain.inspect_hop(proxy_chain.normalize(text), engine_path)
    except proxy_chain.ProxyChainError as exc:
        return jsonify({"success": False, "error": str(exc)}), 500
    payload["success"] = not payload.get("error")
    return jsonify(payload)


@app.route("/api/settings/split", methods=["GET"])
def get_split_settings():
    return jsonify(_split_payload())


@app.route("/api/settings/split", methods=["POST"])
def update_split_settings():
    """Update the configuration and push it onto a live connection.

    Saving used to write the GUI payload straight to disk and stop there, so an
    invalid entry was stored happily and nothing changed until a reconnect.
    """
    from pvpn_cli.split import manager as split_manager
    from pvpn_cli.split import model as split_model

    data = request.json or {}
    try:
        config = split_model.update_config(data, db=Database())
    except split_model.SplitConfigError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"success": False, "error": str(exc)}), 400

    messages = [
        "-> Split Tunneling configuration updated "
        f"({len(config.get('items', []))} items, {config.get('mode')} mode)"
    ]
    print(messages[0], flush=True)

    _reapply_split_live(messages)

    payload = _split_payload()
    payload.update({"success": True, "message": messages[0], "messages": messages})
    return jsonify(payload)


def _reapply_split_live(messages):
    """Update split tunneling on the live tunnel through a privileged path.

    The API server runs as the desktop user. Applying the rules here used to
    clear the state file while every route deletion failed, so removed items
    kept bypassing the VPN until a reboot.
    """
    from pvpn_cli.split import manager as split_manager

    if not split_manager.engine_running():
        return
    try:
        if split_manager.has_privileges():
            result = split_manager.reapply(log=lambda message: print(message, flush=True))
            warnings = list(result.get("warnings") or [])
        else:
            output = run_cli_elevated(["split-tunneling", "reapply"]) or ""
            warnings = [
                line.strip()[len("[WARNING]"):].strip()
                for line in str(output).splitlines()
                if line.strip().startswith("[WARNING]")
            ]
        messages.append("-> Applied to the active connection")
        for warning in warnings:
            messages.append(f"[WARNING] {warning}")
    except Exception as exc:
        messages.append(f"[WARNING] Could not update the active connection: {exc}")
        messages.append("   Reconnect to apply the change.")


@app.route("/api/settings/split/reconcile", methods=["POST"])
def reconcile_split_settings():
    """Drop split tunneling leftovers, e.g. after an unclean shutdown."""
    from pvpn_cli.split import manager as split_manager

    result = split_manager.reconcile(log=lambda message: print(message, flush=True))
    return jsonify({"success": True, **result})


@app.route("/api/settings/split/processes", methods=["GET"])
def list_split_processes():
    """Running user applications, for the application picker."""
    from pvpn_cli.split import manager as split_manager

    try:
        return jsonify({"success": True, "processes": split_manager.list_processes()})
    except Exception as exc:
        return jsonify({"success": False, "error": str(exc), "processes": []})


@app.route("/api/settings/split/validate", methods=["POST"])
def validate_split_item():
    """Check one entry before it is added, so the GUI can explain refusals."""
    from pvpn_cli.split import model as split_model

    data = request.json or {}
    value = (data.get("value") or "").strip()
    item_type = data.get("type") or split_model.guess_type(value)
    if not value:
        return jsonify({"success": False, "error": "A value is required"}), 400
    try:
        normalized = split_model.normalize_value(item_type, value)
    except split_model.SplitConfigError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400
    return jsonify({"success": True, "type": item_type, "value": normalized})

@app.route("/api/settings/backup/export", methods=["POST"])
def export_settings_backup():
    """Body: {categories: [name]}. Returns the backup file as text."""
    data = request.get_json(silent=True)
    categories = data.get("categories") if isinstance(data, dict) else None
    try:
        content = backup.export_backup(Database(), categories)
    except backup.BackupError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400
    return jsonify({"success": True, "content": content})


@app.route("/api/settings/backup/import", methods=["POST"])
def import_settings_backup():
    """Body: {content, categories, imported_config_name?}."""
    data = request.get_json(silent=True)
    data = data if isinstance(data, dict) else {}
    db = Database()
    kill_switch_before = db.get_setting("kill_switch", "false")
    try:
        report = backup.import_backup(
            db, data.get("content"), data.get("categories"), data.get("imported_config_name"))
    except backup.BackupError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400

    # Push the restored values to whatever is already running, like update_settings does.
    messages = []
    applied = report["applied"]
    if backup.SENTRY in applied:
        reload_telemetry_consent()
    if (backup.API_BYPASS in applied and api_bypass.is_enabled(db)
            and api_bypass.get_strategy(db) == api_bypass.STRATEGY_EVENT
            and not api_bypass.cached_events(db)):
        api_bypass.refresh_event_bypass_async()
    if backup.SPLIT in applied:
        _reapply_split_live(messages)
    kill_switch = db.get_setting("kill_switch", "false")
    if kill_switch != kill_switch_before and sys.platform == "linux":
        warning = apply_kill_switch_now(kill_switch == "true")
        if warning:
            messages.append(warning)
    notify_status_change()
    print(f"-> Settings restored from a backup: {', '.join(applied) or 'nothing'}", flush=True)
    return jsonify({"success": True, "messages": messages, **report})


@app.route("/api/awg", methods=["GET"])
def get_awg_configs():
    db = Database()
    configs = db.get_awg_configs()
    return jsonify({"success": True, "configs": configs})

@app.route("/api/awg", methods=["POST"])
def add_awg_config():
    db = Database()
    data = request.json or {}
    name = data.get("name")
    params = data.get("params")
    junk_level = data.get("junk_level", 3)
    if not name or not params:
        return jsonify({"success": False, "error": "name and params required"}), 400
    db.add_awg_config(name, params, junk_level)
    return jsonify({"success": True})

@app.route("/api/awg/generate-i1", methods=["POST"])
def generate_i1():
    data = request.json or {}
    domain = data.get("domain")
    from pvpn_cli.crypto import QuicI1Generator
    import secrets

    if domain:
        i1 = QuicI1Generator.generate_i1(domain)
    else:
        i1 = QuicI1Generator.generate_i1("google.com")

    return jsonify({"success": True, "i1": i1})

@app.route("/api/awg", methods=["DELETE"])
def delete_awg_config():
    db = Database()
    data = request.json or {}
    name = data.get("name")
    if not name:
        return jsonify({"success": False, "error": "name required"}), 400

    if name.startswith("preset-") or name == "vpn-next-default":
        return jsonify({"success": False, "error": "Cannot delete built-in config"}), 400

    db.delete_awg_config(name)
    return jsonify({"success": True})

@app.route("/api/profiles", methods=["GET", "POST"])
def profiles_collection():
    service = ProfileService()
    if request.method == "GET":
        return jsonify({"success": True, "profiles": service.list_profiles()})
    try:
        profile = service.create_profile(request.json or {})
        return jsonify({"success": True, "profile": profile}), 201
    except ProfileValidationError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400


@app.route("/api/profiles/<profile_id>", methods=["GET", "POST", "DELETE"])
def profile_item(profile_id):
    service = ProfileService()
    if request.method == "GET":
        profile = service.get_profile(profile_id)
        if not profile:
            return jsonify({"success": False, "error": "Profile not found"}), 404
        return jsonify({"success": True, "profile": profile})
    if request.method == "DELETE":
        if not service.delete_profile(profile_id):
            return jsonify({"success": False, "error": "Profile not found"}), 404
        return jsonify({"success": True})
    try:
        profile = service.update_profile(profile_id, request.json or {})
        return jsonify({"success": True, "profile": profile})
    except KeyError:
        return jsonify({"success": False, "error": "Profile not found"}), 404
    except ProfileValidationError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400


@app.route("/api/vpn/recents", methods=["GET"])
def get_recent_connections():
    db = Database()
    recents = db.get_recent_connections()
    return jsonify({"success": True, "recents": recents})

@app.route("/api/vpn/connect", methods=["POST"])
def vpn_connect():
    """Connect synchronously and return only after the tunnel is really up."""
    data = request.json or {}
    profile_resolution = None
    if data.get("profile_id"):
        try:
            profile_resolution = ProfileService().resolve_profile(str(data["profile_id"]))
            server = profile_resolution["server_id"]
        except KeyError:
            return jsonify({"success": False, "error": "Profile not found"}), 404
        except ProfileValidationError as exc:
            return jsonify({"success": False, "error": str(exc)}), 400
    else:
        server = data.get("server")
    if not server:
        return jsonify({"success": False, "error": "server or profile_id required"}), 400

    db = Database()
    vpn = ProtonVpnApi()
    if server in ("default", "fastest"):
        strategy = "best" if server == "fastest" else db.get_setting("default_connect_strategy", "best")
        if strategy == "best":
            best = vpn.get_best_server()
            server = best.get("ID") if best else None
        elif strategy == "recent":
            recents = db.get_recent_connections(limit=5)
            server = next((r.get("id") for r in recents if r.get("available")), None)
            if not server:
                best = vpn.get_best_server()
                server = best.get("ID") if best else None
        elif strategy == "custom":
            server = db.get_setting("default_connect_server") or None
            if not server:
                best = vpn.get_best_server()
                server = best.get("ID") if best else None
    if not server:
        return jsonify({"success": False, "error": "Could not determine server to connect."}), 400

    if not connection_operation_lock.acquire(blocking=False):
        return jsonify({"success": False, "error": "Another VPN operation is already running"}), 409

    output_parts = []
    try:
        cleanup_stale_cli_processes()
        db.add_recent_connection(server)
        print(f"-> GUI Connection request: {server}", flush=True)
        connect_cancel.clear()
        with status_state["lock"]:
            status_state["connecting_server"] = server

        # Reconnect based on actual tunnel health, not volatile API memory.
        if tunnel_is_active():
            with status_state["lock"]:
                status_state["vpn_state"] = "DISCONNECTING"
            notify_status_change()
            disconnect_output = run_cli_elevated(["disconnect"], sudo_password=data.get("sudo_password"))
            if disconnect_output:
                output_parts.append(disconnect_output)
            deadline = time.time() + 12
            while tunnel_is_active() and time.time() < deadline:
                time.sleep(0.25)
            if tunnel_is_active():
                raise RuntimeError("The existing VPN tunnel could not be stopped")

        with status_state["lock"]:
            status_state["vpn_state"] = "CONNECTING"
        with handshake_state["lock"]:
            handshake_state["verified"] = False
        notify_status_change()

        connect_args = ["connect", server]
        awg_params = profile_resolution["awg_params"] if profile_resolution else data.get("awg")
        port = profile_resolution["port"] if profile_resolution else int(data.get("port", 0) or 0)
        if awg_params:
            connect_args.append(f"awg={awg_params}")
        if profile_resolution is not None or port:
            connect_args.append(f"--port={port}")

        connect_output = run_cli_elevated(connect_args, sudo_password=data.get("sudo_password"))
        # Counted once the CLI ran, so a password prompt is not an attempt.
        record_count("vpn_connection_attempt")
        if connect_output:
            output_parts.append(connect_output)

        if connect_cancel.is_set():
            raise ConnectCancelled()
        # routing_state.json is written before route setup; wait for awg0 too.
        # Without it the CLI never started a tunnel, so there is nothing to wait for.
        deadline = time.time() + (35 if routing_state_exists() else 0)
        while not tunnel_is_active() and time.time() < deadline:
            if connect_cancel.is_set():
                raise ConnectCancelled()
            time.sleep(0.25)
        if not tunnel_is_active():
            raise RuntimeError(cli_error_line(connect_output)
                               or "The VPN CLI exited, but the awg0 tunnel did not come up")

        # The CLI already waited for the handshake; confirm it here so the GUI
        # never shows Connected for a tunnel the peer never answered.
        if handshake_verification_enabled():
            # Android's VpnState.VERIFYING: awg0 is up and the usability check (handshake) is running.
            with status_state["lock"]:
                status_state["vpn_state"] = "VERIFYING"
            notify_status_change()
            from pvpn_cli.handshake import read_settings
            _mode, handshake_timeout = read_settings()
            deadline = time.time() + handshake_timeout + 2
            while not tunnel_is_verified() and time.time() < deadline:
                if connect_cancel.is_set():
                    raise ConnectCancelled()
                time.sleep(0.25)
            if not tunnel_is_verified():
                raise RuntimeError("The tunnel came up, but the server never answered a handshake")
        else:
            wait_for_usable_tunnel(db)

        with status_state["lock"]:
            status_state["vpn_state"] = "CONNECTED"
        record_outcome("vpn_connection", failure="failure")
        # A scheduled IP rotation reconnects with the same port and obfuscation.
        ip_rotation.save_overrides(db, db.get_setting("active_server_name", ""), connect_args[2:])
        notify_status_change()

        if profile_resolution and profile_resolution.get("auto_open_url"):
            from pvpn_cli.routing import get_config_dir
            routing_file = os.path.join(get_config_dir(), "routing_state.json")
            ProfileService.open_url_when_connected(profile_resolution["auto_open_url"], routing_file)

        output = "\n".join(output_parts)
        response = {
            "success": True,
            "message": f"Connected to {server}.",
            "messages": output.splitlines() if output else [],
            "vpn_state": "CONNECTED",
        }
        if profile_resolution:
            response["profile"] = profile_resolution["profile"]
            response["resolved_server"] = profile_resolution["server"]
        return jsonify(response)
    except ConnectCancelled:
        # Disconnect is waiting for the lock and tears the tunnel down next.
        print("-> Connect cancelled by the user", flush=True)
        with status_state["lock"]:
            status_state["vpn_state"] = "DISCONNECTING"
        notify_status_change()
        return jsonify({"success": False, "cancelled": True, "vpn_state": "DISCONNECTING"})
    except SudoRequiredError as sudo_exc:
        final_state = "CONNECTED" if tunnel_is_active() else "DISCONNECTED"
        with status_state["lock"]:
            status_state["vpn_state"] = final_state
        notify_status_change()
        return jsonify({"success": False, "requires_password": True, "incorrect_password": getattr(sudo_exc, "incorrect", False), "vpn_state": final_state}), 401
    except Exception as exc:
        record_outcome("vpn_connection", error=exc, failure="failure")
        final_state = "CONNECTED" if tunnel_is_active() else "DISCONNECTED"
        with status_state["lock"]:
            status_state["vpn_state"] = final_state
        notify_status_change()
        return jsonify({
            "success": False,
            "error": str(exc),
            "messages": "\n".join(output_parts).splitlines(),
            "vpn_state": final_state,
        }), 400
    finally:
        with status_state["lock"]:
            status_state["connecting_server"] = ""
        connection_operation_lock.release()


@app.route("/api/vpn/disconnect", methods=["POST"])
def vpn_disconnect():
    """Disconnect synchronously and return only after awg0 is gone."""
    if not connection_operation_lock.acquire(blocking=False):
        # Disconnect doubles as "cancel": the running connect stops at its next
        # checkpoint, then this request tears down whatever it brought up.
        connect_cancel.set()
        print("-> Disconnect requested during a VPN operation; cancelling it", flush=True)
        with status_state["lock"]:
            status_state["vpn_state"] = "DISCONNECTING"
        notify_status_change()
        if not connection_operation_lock.acquire(timeout=90):
            return jsonify({"success": False, "error": "Another VPN operation is already running"}), 409
    connect_cancel.clear()
    try:
        cleanup_stale_cli_processes()
        print("-> GUI Disconnect request", flush=True)
        with status_state["lock"]:
            status_state["vpn_state"] = "DISCONNECTING"
        notify_status_change()

        data = request.json or {}
        output = run_cli_elevated(["disconnect"], sudo_password=data.get("sudo_password"))
        deadline = time.time() + 12
        while tunnel_is_active() and time.time() < deadline:
            time.sleep(0.25)
        if tunnel_is_active():
            raise RuntimeError("The VPN tunnel did not stop")

        with status_state["lock"]:
            status_state["vpn_state"] = "DISCONNECTED"
        with handshake_state["lock"]:
            handshake_state["verified"] = False
        notify_status_change()
        return jsonify({
            "success": True,
            "message": "VPN disconnected.",
            "messages": output.splitlines() if output else [],
            "vpn_state": "DISCONNECTED",
        })
    except SudoRequiredError as sudo_exc:
        final_state = "CONNECTED" if tunnel_is_active() else "DISCONNECTED"
        with status_state["lock"]:
            status_state["vpn_state"] = final_state
        notify_status_change()
        return jsonify({"success": False, "requires_password": True, "incorrect_password": getattr(sudo_exc, "incorrect", False), "vpn_state": final_state}), 401
    except Exception as exc:
        final_state = "CONNECTED" if tunnel_is_active() else "DISCONNECTED"
        with status_state["lock"]:
            status_state["vpn_state"] = final_state
        notify_status_change()
        return jsonify({"success": False, "error": str(exc), "vpn_state": final_state}), 400
    finally:
        connection_operation_lock.release()


@app.route("/api/logs", methods=["GET"])
def get_logs():
    from .routing import get_config_dir
    config_dir = get_config_dir()
    log_files = ["client.log", "daemon.log", "awg.log", "service.log"]
    logs = {}
    for filename in log_files:
        path = os.path.join(config_dir, filename)
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    # Return last 1000 lines for efficiency
                    lines = f.readlines()
                    logs[filename] = "".join(lines[-1000:])
            except Exception as e:
                logs[filename] = f"Error reading log: {str(e)}"
        else:
            logs[filename] = "Log file not found."
    return jsonify(logs)

def wait_for_usable_tunnel(db):
    """The balanced and aggressive "wait for verification". A timed out probe keeps the tunnel."""
    from pvpn_cli.handshake import read_settings
    mode, _timeout = read_settings()
    if mode not in connection_health.PROFILES or not connection_health.read_behavior(db).require_verification:
        return
    with status_state["lock"]:
        status_state["vpn_state"] = "VERIFYING"
    notify_status_change()
    if not connection_health.wait_until_usable(mode, cancelled=connect_cancel.is_set):
        print("[WARNING] The usability probe timed out; keeping the established tunnel", flush=True)
    if connect_cancel.is_set():
        raise ConnectCancelled()


def reconnect_unhealthy_tunnel(reason):
    """Rebuild the tunnel to the same server with the same port and obfuscation."""
    db = Database()
    server = db.get_setting("active_server_name", "") or "default"
    if not connection_operation_lock.acquire(blocking=False):
        return
    try:
        print(f"-> {reason}; reconnecting to {server}", flush=True)
        with status_state["lock"]:
            status_state["vpn_state"] = "CONNECTING"
        with handshake_state["lock"]:
            handshake_state["verified"] = False
        notify_status_change()
        try:
            run_cli_elevated(["connect", server, *ip_rotation.load_overrides(db, server)])
        except SudoRequiredError as sudo_exc:
            # Without the system service an unattended reconnect cannot elevate.
            print("[WARNING] Automatic reconnect needs the privileged service; skipping", flush=True)
        except Exception as exc:
            print(f"[WARNING] Automatic reconnect failed: {exc}", flush=True)
    finally:
        state = "CONNECTED" if tunnel_is_verified() else "DISCONNECTED"
        with status_state["lock"]:
            status_state["vpn_state"] = state
        connection_operation_lock.release()
        notify_status_change()


def watch_transport(monitor, mode):
    """Balanced and aggressive modes: rebuild a tunnel whose engine keeps reporting transport failures."""
    if mode not in connection_health.PROFILES or connection_operation_lock.locked() or not tunnel_is_active():
        monitor.reset()
        return
    behavior = connection_health.read_behavior(Database())
    if not behavior.detect_failures:
        monitor.reset()
        return
    error_log = os.path.join(os.path.dirname(awg_log_path()), "client.log")
    if not monitor.poll(mode, error_log, awg_log_path(), time.monotonic()) or not behavior.auto_reconnect:
        return
    if connection_health.probe_tunnel():
        # One unreachable destination is not a dead tunnel.
        monitor.recovered()
        return
    monitor.reconnecting(time.monotonic())
    reconnect_unhealthy_tunnel("Tunnel transport is unresponsive")
    monitor.reset()


def handshake_watcher():
    """Watch the tunnel's health and reconnect when it stops answering."""
    from pvpn_cli.handshake import (
        HEALTH_STALLED,
        HEALTH_VERIFIED,
        HandshakeTracker,
        MODE_HANDSHAKE,
        read_settings,
    )

    tracker = HandshakeTracker()
    monitor = connection_health.TransportMonitor()
    while True:
        time.sleep(1)
        try:
            mode, timeout = read_settings()
            if mode != MODE_HANDSHAKE:
                tracker.reset()
                watch_transport(monitor, mode)
                continue

            monitor.reset()
            tracker.timeout_seconds = float(timeout)

            if not tunnel_is_active():
                tracker.reset()
                with handshake_state["lock"]:
                    changed = handshake_state["verified"]
                    handshake_state["verified"] = False
                if changed:
                    notify_status_change()
                continue

            # Connect and disconnect own the tunnel while they run.
            if connection_operation_lock.locked():
                continue

            health = tracker.poll(awg_log_path())
            verified = health == HEALTH_VERIFIED
            with handshake_state["lock"]:
                changed = handshake_state["verified"] != verified
                handshake_state["verified"] = verified
            if changed:
                notify_status_change()

            if health == HEALTH_STALLED:
                # AmneziaWG kept retrying a handshake past the deadline, so the
                # session was dropped (typically by DPI). Rebuild it.
                tracker.reset()
                reconnect_unhealthy_tunnel("Handshake lost")
        except Exception as exc:
            print(f"[WARNING] Handshake watcher error: {exc}", flush=True)


def rotate_ip():
    """Move the running tunnel to another server (Android's rotateIp())."""
    db = Database()
    current = db.get_setting("active_server_name", "")
    candidate = ip_rotation.select_server(
        db.get_all_servers(),
        current,
        ProtonVpnApi().get_max_tier(),
        db.get_setting(ip_rotation.KEY_KEEP_COUNTRY, "true") == "true",
    )
    if candidate is None:
        print("[WARNING] IP rotation skipped: no eligible alternative server", flush=True)
        return
    if not connection_operation_lock.acquire(blocking=False):
        return
    try:
        if not tunnel_is_active():
            return
        options = ip_rotation.load_overrides(db, current)
        print(f"-> Rotating IP from {current} to {candidate['name']}", flush=True)
        connect_cancel.clear()
        with status_state["lock"]:
            status_state["vpn_state"] = "CONNECTING"
            status_state["connecting_server"] = candidate["id"]
        with handshake_state["lock"]:
            handshake_state["verified"] = False
        notify_status_change()
        try:
            # Elevation is checked before anything is torn down, so a refusal
            # leaves the current tunnel untouched.
            run_cli_elevated(["connect", candidate["id"], *options])
            record_count("vpn_connection_attempt")
            record_outcome("vpn_connection", failure="failure")
            ip_rotation.save_overrides(db, candidate["name"], options)
        except SudoRequiredError:
            print("[WARNING] IP rotation needs the privileged service or passwordless sudo; skipping", flush=True)
        except Exception as exc:
            record_outcome("vpn_connection", error=exc, failure="failure")
            print(f"[WARNING] IP rotation failed: {exc}", flush=True)
    finally:
        with status_state["lock"]:
            if connect_cancel.is_set():
                status_state["vpn_state"] = "DISCONNECTING"
            else:
                status_state["vpn_state"] = "CONNECTED" if tunnel_is_verified() else "DISCONNECTED"
            status_state["connecting_server"] = ""
        connection_operation_lock.release()
        notify_status_change()


def rotation_tunnel_id(db):
    """Identity of the connected tunnel, or None while there is nothing to rotate."""
    if db.get_setting(ip_rotation.KEY_ENABLED, "false") != "true":
        return None
    if connection_operation_lock.locked() or not tunnel_is_verified():
        return None
    from pvpn_cli.routing import get_config_dir
    try:
        started = os.path.getmtime(os.path.join(get_config_dir(), "routing_state.json"))
    except OSError:
        return None
    return db.get_setting("active_server_name", ""), started


def ip_rotation_watcher():
    """Rotate the public IP on the schedule chosen in the IP rotation settings."""
    timer = ip_rotation.RotationTimer()
    while True:
        time.sleep(1)
        try:
            db = Database()
            interval = ip_rotation.normalize_interval(db.get_setting(ip_rotation.KEY_INTERVAL, ""))
            if timer.due(time.monotonic(), interval, rotation_tunnel_id(db)):
                rotate_ip()
        except Exception as exc:
            print(f"[WARNING] IP rotation watcher error: {exc}", flush=True)


def status_watcher():
    """Publish real tunnel changes without racing an active operation."""
    last_active = tunnel_is_verified()
    with status_state["lock"]:
        status_state["vpn_state"] = "CONNECTED" if last_active else "DISCONNECTED"

    while True:
        time.sleep(0.5)
        active = tunnel_is_active()
        # vpn_connect/vpn_disconnect own transitional states while their CLI
        # subprocess is running. The watcher only reconciles idle/external changes.
        if connection_operation_lock.locked():
            continue
        desired = "CONNECTED" if active else "DISCONNECTED"
        with status_state["lock"]:
            changed = active != last_active or status_state["vpn_state"] != desired
            if changed:
                status_state["vpn_state"] = desired
        if changed:
            last_active = active
            notify_status_change()

# --------------------------------------------------------------------------
# Server scan (port of the Android ServerScanScreen backend)
# --------------------------------------------------------------------------

def _refresh_scan_certificate():
    """Registers a new WireGuard key like /api/cert/register. The stored key is
    only replaced once the API accepted the new one."""
    from pvpn_cli.crypto import ProtonCrypto
    db = Database()
    mode = "persistent" if db.get_setting("extended_cert", "false") == "true" else None
    wg_priv, public_key = ProtonCrypto.generate_vpn_keys()
    response = ProtonVpnApi().register_cert(public_key, mode=mode)
    db.update_certificate(wg_priv, response.get("Certificate", public_key),
                          response.get("ExpirationTime", 0), response.get("RefreshTime", 0))


def _current_vpn_state():
    with status_state["lock"]:
        return status_state["vpn_state"]


_server_scan_manager = None
_server_scan_manager_lock = threading.Lock()


def get_server_scan_manager():
    global _server_scan_manager
    with _server_scan_manager_lock:
        if _server_scan_manager is None:
            from pvpn_cli.server_scan import ServerScanManager
            _server_scan_manager = ServerScanManager(
                database_factory=Database,
                vpn_state=_current_vpn_state,
                tunnel_active=tunnel_is_active,
                refresh_certificate=_refresh_scan_certificate,
            )
        return _server_scan_manager


@app.route("/api/server-scan", methods=["GET"])
def server_scan_status():
    from pvpn_cli import server_scan
    db = Database()
    return jsonify({
        "success": True,
        "state": get_server_scan_manager().state(),
        "preferences": server_scan.load_preferences(db),
        "summary": db.get_server_probe_summary(),
    })


@app.route("/api/server-scan/catalog", methods=["GET"])
def server_scan_catalog():
    from pvpn_cli import server_scan
    return jsonify({"success": True, "servers": server_scan.catalog(Database())})


@app.route("/api/server-scan/badges", methods=["GET"])
def server_scan_badges():
    from pvpn_cli import server_scan
    return jsonify({"success": True, **server_scan.availability_badges(Database())})


@app.route("/api/server-scan/results", methods=["GET"])
def server_scan_results():
    server_id = request.args.get("server")
    if not server_id:
        return jsonify({"success": False, "error": "Missing server"}), 400
    return jsonify({"success": True, "results": Database().get_server_probe_results(server_id)})


@app.route("/api/server-scan/results", methods=["DELETE"])
def server_scan_clear_results():
    if get_server_scan_manager().is_running():
        return jsonify({"success": False, "error": "Scan is running"}), 409
    db = Database()
    db.clear_server_probe_results()
    return jsonify({"success": True, "summary": db.get_server_probe_summary()})


@app.route("/api/server-scan/preferences", methods=["POST"])
def server_scan_preferences():
    from pvpn_cli import server_scan
    data = request.json or {}
    if not isinstance(data, dict):
        return jsonify({"success": False, "error": "Invalid preferences"}), 400
    return jsonify({"success": True, "preferences": server_scan.save_preferences(Database(), data)})


@app.route("/api/server-scan/start", methods=["POST"])
def server_scan_start():
    data = request.json or {}
    manager = get_server_scan_manager()
    if not manager.start(data.get("scope")):
        return jsonify({"success": False, "error": "Scan is already running"}), 409
    return jsonify({"success": True, "state": manager.state()})


@app.route("/api/server-scan/stop", methods=["POST"])
def server_scan_stop():
    manager = get_server_scan_manager()
    manager.stop()
    return jsonify({"success": True, "state": manager.state()})


def forget_cached_state():
    """Drop what was derived from data the Debug screen has just replaced."""
    with last_status_cache["lock"]:
        last_status_cache["data"] = None
    reload_telemetry_consent()
    location_wakeup.set()
    notify_status_change()


app.register_blueprint(debug_routes.create_blueprint(
    lambda: global_debug_mode and bool(global_api_token),
    connection_operation_lock, lambda: tunnel_is_active(), forget_cached_state))


def run_api_server(port=34115, debug=False, api_token=None):
    global global_api_token, global_debug_mode
    global_api_token = api_token
    global_debug_mode = bool(debug)
    reload_telemetry_consent()
    import logging
    log = logging.getLogger('werkzeug')
    if debug:
        log.setLevel(logging.INFO)
    else:
        log.setLevel(logging.ERROR)

    # The GUI's status poll and its event stream are housekeeping, not events
    # worth a log line each. In debug mode they used to arrive several times a
    # second and pushed everything else out of the visible scrollback, which is
    # how an endless run of 401s went unnoticed for so long. Failures still get
    # through: only successful requests to these two paths are dropped.
    class _QuietPolling(logging.Filter):
        NOISY = ('GET /api/status ', 'GET /api/events ')

        def filter(self, record):
            message = record.getMessage()
            if ' 200 ' not in message:
                return True
            return not any(path in message for path in self.NOISY)

    log.addFilter(_QuietPolling())

    # Start status watcher
    watcher = threading.Thread(target=status_watcher, daemon=True)
    watcher.start()

    # Pick up writes by CLI commands run next to the GUI
    threading.Thread(target=data_watcher, daemon=True).start()

    # Start handshake verification watcher
    verifier = threading.Thread(target=handshake_watcher, daemon=True)
    verifier.start()

    # Start scheduled IP rotation
    rotator = threading.Thread(target=ip_rotation_watcher, daemon=True)
    rotator.start()

    # Start traffic tracker
    tracker = threading.Thread(target=traffic_tracker, daemon=True)
    tracker.start()

    # Start location tracker
    locator = threading.Thread(target=location_tracker, daemon=True)
    locator.start()

    # A reboot or a crash leaves the split-tunneling state file behind while
    # every route and helper process is already gone. Reconciling here is what
    # makes the feature survive a restart instead of appearing dead.
    try:
        from pvpn_cli.split import manager as split_manager

        outcome = split_manager.reconcile(log=lambda message: print(message, flush=True))
        if outcome.get("cleaned"):
            print("-> Cleared split tunneling leftovers from a previous session.", flush=True)
    except Exception as exc:
        print(f"[WARNING] Split tunneling reconcile failed: {exc}", flush=True)

    print(f"Starting API Daemon on port {port} (Debug: {debug})...", flush=True)
    try:
        app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False)
    except OSError as exc:
        # Losing the bind used to be a bare traceback, which said nothing about
        # the real situation: a second instance was starting while the first one
        # still owned the port. The window of that second instance then talked
        # to the surviving backend with a token it had never issued, and every
        # request came back 401 for as long as both stayed open.
        if exc.errno == errno.EADDRINUSE:
            print(
                f"[ERROR] Port {port} is already in use, most likely by another "
                f"ProtonVPN-Next instance. Close it, or pass --port to run a "
                f"second one alongside it.",
                file=sys.stderr,
                flush=True,
            )
            sys.exit(1)
        raise