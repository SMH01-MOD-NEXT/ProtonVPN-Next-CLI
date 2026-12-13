"""Proxy chain: route the Proton tunnel through up to four proxies.

The first hop is the one the Proton WireGuard endpoint dials through; the
last hop is the one this machine connects to directly. Parsing and validation
happen in the engine (`pvpn-engine parse-links`), so the CLI accepts exactly
what the tunnel can run.
"""

import base64
import ipaddress
import json
import socket
import subprocess

KEY_ENABLED = "proxy_chain_enabled"
KEY_HOPS = "proxy_chain_hops"
MAX_HOPS = 4
MAX_HOP_BYTES = 256 * 1024
INSPECT_TIMEOUT = 20


class ProxyChainError(Exception):
    pass


def is_enabled(db) -> bool:
    return db.get_setting(KEY_ENABLED, "false") == "true"


def load_hops(db) -> list:
    try:
        hops = json.loads(db.get_setting(KEY_HOPS, "[]") or "[]")
    except (TypeError, ValueError):
        return []
    if not isinstance(hops, list):
        return []
    return [hop for hop in hops if isinstance(hop, str) and hop.strip()][:MAX_HOPS]


def normalize(text: str) -> str:
    return "\n".join(line.rstrip() for line in text.strip().splitlines())


def save(db, hops=None, enabled=None):
    if hops is not None:
        if not isinstance(hops, list) or not all(isinstance(hop, str) for hop in hops):
            raise ProxyChainError("Expected a list of proxy texts.")
        cleaned = [normalize(hop) for hop in hops if hop.strip()]
        if len(cleaned) > MAX_HOPS:
            raise ProxyChainError(f"A chain holds at most {MAX_HOPS} proxies.")
        if len(set(cleaned)) != len(cleaned):
            raise ProxyChainError("The same proxy is in the chain twice.")
        for hop in cleaned:
            if len(hop.encode()) > MAX_HOP_BYTES:
                raise ProxyChainError("A proxy entry is too large.")
        db.set_setting(KEY_HOPS, json.dumps(cleaned))
    if enabled is not None:
        db.set_setting(KEY_ENABLED, "true" if enabled else "false")


def inspect(text: str, engine_path: str) -> dict:
    """{"hops": [...], "error"?: str} from the engine's parser."""
    if len(text.encode()) > MAX_HOP_BYTES:
        return {"hops": [], "error": "The text is too large."}
    try:
        result = subprocess.run(
            [engine_path, "parse-links"], input=text, capture_output=True, text=True,
            timeout=INSPECT_TIMEOUT, encoding="utf-8",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ProxyChainError(f"Cannot run the engine to check the proxy: {exc}") from exc
    for line in reversed(result.stdout.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                payload = json.loads(line)
            except ValueError:
                break
            if isinstance(payload, dict) and isinstance(payload.get("hops"), list):
                return payload
            break
    detail = (result.stderr or result.stdout).strip().splitlines()
    raise ProxyChainError("The engine did not answer: " + (detail[-1] if detail else f"exit code {result.returncode}"))


def inspect_hop(text: str, engine_path: str) -> dict:
    """One hop: the parsed proxy, or an error when the text is not exactly one proxy."""
    payload = inspect(text, engine_path)
    if payload.get("error"):
        return payload
    if len(payload["hops"]) != 1:
        return {"hops": payload["hops"], "error": f"Expected one proxy, found {len(payload['hops'])}."}
    return payload


def resolve(host: str, resolver=socket.getaddrinfo) -> str:
    """An address for host, IPv4 first: routes and the kill switch pin one address."""
    try:
        return str(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        pass
    try:
        infos = resolver(host, None, 0, socket.SOCK_STREAM)
    except (OSError, UnicodeError) as exc:
        raise ProxyChainError(f"Cannot resolve the proxy server {host}: {exc}") from exc
    addresses = [info[4][0] for info in infos]
    for family in (socket.AF_INET, socket.AF_INET6):
        for info, address in zip(infos, addresses):
            if info[0] == family:
                return address
    raise ProxyChainError(f"Cannot resolve the proxy server {host}.")


def prepare(hops: list, engine_path: str, resolver=socket.getaddrinfo):
    """Check every hop and resolve its server.

    Returns (engine section, address of the last hop, hop summaries). Names are
    resolved here, before the tunnel takes the default route, and handed to
    the engine as overrides so it never needs DNS for the chain itself.
    """
    if not hops:
        raise ProxyChainError("The proxy chain is on but has no proxies.")
    if len(hops) > MAX_HOPS:
        raise ProxyChainError(f"A chain holds at most {MAX_HOPS} proxies.")
    overrides, summaries, last_ip = {}, [], None
    for index, text in enumerate(hops, 1):
        payload = inspect_hop(text, engine_path)
        if payload.get("error"):
            raise ProxyChainError(f"Proxy {index}: {payload['error']}")
        hop = payload["hops"][0]
        server = str(hop.get("server") or "")
        address = resolve(server, resolver)
        if address != server.strip("[]"):
            overrides[server.lower().rstrip(".")] = address
        summaries.append(hop)
        last_ip = address
    lines = ["", "[ProxyChain]"]
    lines += ["Hop = " + base64.b64encode(text.encode()).decode() for text in hops]
    lines += [f"Override = {host}={ip}" for host, ip in overrides.items()]
    return "\n".join(lines) + "\n", last_ip, summaries


def state(db) -> dict:
    return {"enabled": is_enabled(db), "hops": load_hops(db), "max_hops": MAX_HOPS}
