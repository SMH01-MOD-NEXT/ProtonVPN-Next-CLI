"""Developer tools behind the Debug screen (DebugSettingsScreen.kt).

Security: these endpoints hand out the session tokens and the WireGuard private key and can wipe the
application's data. They exist only for a development build of the GUI: the server has to run with
--debug and an API token, without which any web page could reach it through CORS.
"""

from __future__ import annotations

import base64
import json
import os
import platform
import re
import shutil
import sys
import time
from typing import Callable

from flask import Blueprint, jsonify, request

from pvpn_cli.auth import ProtonAuthApi
from pvpn_cli.database import Database
from pvpn_cli.vpn import ProtonVpnApi

MAX_SESSION_TEXT = 64 * 1024
MAX_TOKEN = 4096
MAX_CERTIFICATE = 16 * 1024
MAX_FILE_NAME = 64
# Every field of the Android SessionEntity: its decoder rejects anything else.
SESSION_KEYS = frozenset((
    "id", "accessToken", "refreshToken", "sessionId", "userId", "userTier",
    "wgPrivateKey", "wgPublicKeyPem", "wgCertificate", "certExpiresAt", "certRefreshAt",
    "wgAlternateCertificate", "altCertExpiresAt", "altCertRefreshAt", "isExtendedCertEnabled",
    "vpnIpv4", "vpnIpv6", "vpnDns",
))
TIME_KEYS = ("userTier", "certExpiresAt", "certRefreshAt")


class InvalidSession(ValueError):
    pass


def _token(data: dict, key: str, required: bool = True) -> str:
    value = data.get(key)
    if not isinstance(value, str) or len(value) > MAX_TOKEN or (required and not value):
        raise InvalidSession(key)
    # Tokens end up in request headers.
    if value and (not value.isprintable() or any(char.isspace() for char in value)):
        raise InvalidSession(key)
    return value


def parse_session(text) -> dict:
    """Validate a session exported by this application or by Android."""
    try:
        if not isinstance(text, str) or len(text.encode("utf-8")) > MAX_SESSION_TEXT:
            raise InvalidSession("size")
        data = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise InvalidSession("json") from exc
    if not isinstance(data, dict) or set(data) - SESSION_KEYS:
        raise InvalidSession("keys")

    session = {key: _token(data, key) for key in ("accessToken", "refreshToken", "sessionId")}
    session["userId"] = _token(data, "userId", required=False)

    private_key = data.get("wgPrivateKey")
    if private_key is not None:
        # Security: the key becomes a line of the engine configuration.
        try:
            decoded = base64.b64decode(private_key, validate=True)
        except (TypeError, ValueError) as exc:
            raise InvalidSession("wgPrivateKey") from exc
        if len(decoded) != 32:
            raise InvalidSession("wgPrivateKey")
    session["wgPrivateKey"] = private_key

    certificate = data.get("wgCertificate")
    if certificate is not None and (not isinstance(certificate, str) or len(certificate) > MAX_CERTIFICATE):
        raise InvalidSession("wgCertificate")
    session["wgCertificate"] = certificate

    for key in TIME_KEYS:
        value = data.get(key, 0)
        # type() keeps booleans out; the bound keeps the value storable.
        if type(value) is not int or not 0 <= value < 2 ** 62:
            raise InvalidSession(key)
        session[key] = value

    extended = data.get("isExtendedCertEnabled", False)
    if not isinstance(extended, bool):
        raise InvalidSession("isExtendedCertEnabled")
    session["isExtendedCertEnabled"] = extended
    return session


def store_session(db: Database, session: dict) -> None:
    # The new account must not inherit the previous one's certificate.
    db.clear_session()
    db.save_session(session["accessToken"], session["refreshToken"], session["sessionId"], session["userId"])
    if session["wgPrivateKey"] or session["wgCertificate"]:
        db.update_certificate(session["wgPrivateKey"], session["wgCertificate"],
                              session["certExpiresAt"], session["certRefreshAt"])
    db.set_setting("extended_cert", "true" if session["isExtendedCertEnabled"] else "false")


def export_session(db: Database, tier=None):
    """The session as Android serializes it (defaults are left out), or None without a session."""
    stored = db.get_session()
    if not stored or not stored.get("access_token"):
        return None
    data = {
        "accessToken": stored["access_token"],
        "refreshToken": stored.get("refresh_token") or "",
        "sessionId": stored.get("uid") or "",
        "userId": stored.get("user_id") or "",
    }
    optional = (
        ("userTier", tier),
        ("wgPrivateKey", stored.get("wg_private_key")),
        ("wgCertificate", stored.get("wg_certificate")),
        ("certExpiresAt", stored.get("cert_expires_at")),
        ("certRefreshAt", stored.get("cert_refresh_at")),
        ("isExtendedCertEnabled", db.get_setting("extended_cert", "false") == "true"),
    )
    data.update((key, value) for key, value in optional if value)
    return json.dumps(data, separators=(",", ":"), ensure_ascii=False)


def certificate_dates(pem):
    """(issued, expires) in local time, or (None, None) if there is no readable certificate."""
    if not pem:
        return None, None
    try:
        from cryptography import x509
        certificate = x509.load_pem_x509_certificate(pem.encode("utf-8"))
        return tuple(moment.astimezone().strftime("%Y-%m-%d %H:%M:%S")
                     for moment in (certificate.not_valid_before_utc, certificate.not_valid_after_utc))
    except Exception:
        return None, None


def device_info() -> dict:
    model, brand = platform.machine(), ""
    os_name = f"{platform.system()} {platform.release()}"
    if sys.platform == "linux":
        def dmi(name):
            try:
                with open(f"/sys/class/dmi/id/{name}", encoding="utf-8") as handle:
                    return handle.read().strip()
            except OSError:
                return ""

        model, brand = dmi("product_name") or model, dmi("sys_vendor")
        try:
            distribution = platform.freedesktop_os_release().get("PRETTY_NAME", "Linux")
        except OSError:
            distribution = "Linux"
        os_name = f"{distribution} (kernel {platform.release()}, {platform.machine()})"
    elif sys.platform == "win32":
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\BIOS") as key:
                model = winreg.QueryValueEx(key, "SystemProductName")[0]
                brand = winreg.QueryValueEx(key, "SystemManufacturer")[0]
        except OSError:
            pass
        os_name = f"Windows {platform.release()} ({platform.version()}, {platform.machine()})"
    return {"model": model, "brand": brand, "os": os_name}


def export_config(db: Database, server: dict):
    """(file name, engine configuration) for one server, without the split tunneling and NetShield parts."""
    from pvpn_cli.cli.commands import connection

    session = db.get_session()
    if not session or not session.get("wg_private_key"):
        raise ValueError("No active session")
    nodes = server.get("Servers") or [{}]
    entry_ip, public_key = nodes[0].get("EntryIP"), nodes[0].get("X25519PublicKey")
    if not entry_ip or not public_key:
        raise ValueError("Missing IP or PublicKey in server response")
    awg_str, _name = connection.stored_awg_string(db)
    content = connection.build_tunnel_config(db, session["wg_private_key"], public_key, entry_ip, awg_str)
    name = re.sub(r"[^A-Za-z0-9#._-]", "_", str(server.get("Name") or "server"))[:MAX_FILE_NAME]
    return f"proton_{name}.conf", content


def factory_reset(db: Database) -> None:
    """Delete everything the user stored: the database, split tunneling rules, NetShield lists
    and the last engine configuration, which holds the private key."""
    from pvpn_cli import netshield
    from pvpn_cli.routing import get_config_dir
    from pvpn_cli.split import model as split_model

    db.factory_reset()
    for path in (split_model.config_path(), os.path.join(get_config_dir(), "connection.conf")):
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
    try:
        shutil.rmtree(netshield.netshield_dir())
    except FileNotFoundError:
        pass


def _error(message: str, status: int = 400):
    return jsonify({"success": False, "error": message}), status


def create_blueprint(enabled: Callable[[], bool], operation_lock,
                     tunnel_is_active: Callable[[], bool], state_changed: Callable[[], None]) -> Blueprint:
    """enabled tells whether this is a development build with a protected API."""
    blueprint = Blueprint("debug", __name__, url_prefix="/api/debug")

    @blueprint.before_request
    def only_for_development():
        if not enabled():
            return _error("Not found", 404)

    def exclusively(action):
        """Runs action while no connect or disconnect can read the data it replaces."""
        if not operation_lock.acquire(blocking=False):
            return _error("Another VPN operation is already running", 409)
        try:
            return action()
        finally:
            operation_lock.release()

    @blueprint.route("/info", methods=["GET"])
    def info():
        db = Database()
        stored = db.get_session()
        session = None
        if stored and stored.get("access_token"):
            issued, expires = certificate_dates(stored.get("wg_certificate"))
            session = {
                "user_id": stored.get("user_id") or "",
                "tier": ProtonVpnApi().fetch_max_tier(),
                "session_id": stored.get("uid") or "",
                "issued": issued,
                "expires": expires,
            }
        return jsonify({"success": True, "session": session, "device": device_info()})

    @blueprint.route("/session", methods=["GET"])
    def get_session_json():
        db = Database()
        text = export_session(db, ProtonVpnApi().fetch_max_tier())
        if text is None:
            return _error("No active session to export")
        return jsonify({"success": True, "session": text})

    @blueprint.route("/session", methods=["POST"])
    def import_session():
        data = request.get_json(silent=True)
        try:
            session = parse_session(data.get("session") if isinstance(data, dict) else None)
        except InvalidSession:
            return jsonify({"success": False, "code": "invalid_session", "error": "Invalid session JSON"}), 400

        def apply():
            store_session(Database(), session)
            state_changed()
            # As on Android the session stays stored when the server list cannot be fetched.
            try:
                ProtonVpnApi().fetch_servers()
            except Exception as exc:
                return _error(str(exc))
            return jsonify({"success": True})

        return exclusively(apply)

    @blueprint.route("/session/refresh", methods=["POST"])
    def refresh_session():
        try:
            ProtonAuthApi().refresh_session()
        except Exception as exc:
            return _error(str(exc))
        return jsonify({"success": True})

    @blueprint.route("/cert/expire", methods=["POST"])
    def expire_certificate():
        db = Database()
        stored = db.get_session()
        if not stored or not stored.get("wg_private_key"):
            return _error("No active session")
        expired = int(time.time()) - 5
        db.update_certificate(stored["wg_private_key"], stored.get("wg_certificate"), expired, expired)
        return jsonify({"success": True})

    @blueprint.route("/config", methods=["GET"])
    def config():
        server = ProtonVpnApi().get_server_by_name(request.args.get("server_id", ""))
        if not server:
            return _error("Server not found", 404)
        try:
            file_name, content = export_config(Database(), server)
        except ValueError as exc:
            return _error(str(exc))
        return jsonify({"success": True, "file_name": file_name, "content": content})

    @blueprint.route("/domains", methods=["GET"])
    def domains():
        try:
            return jsonify({"success": True, "domains": ProtonAuthApi().get_available_domains()})
        except Exception as exc:
            return _error(str(exc))

    @blueprint.route("/reset", methods=["POST"])
    def reset():
        def wipe():
            if tunnel_is_active():
                return _error("Disconnect the VPN first", 409)
            factory_reset(Database())
            state_changed()
            print("-> All application data was cleared from the Debug screen", flush=True)
            return jsonify({"success": True})

        return exclusively(wipe)

    return blueprint
