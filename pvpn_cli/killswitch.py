"""Linux kill switch backed by a dedicated nftables table.

Standard mode, as in the Proton desktop clients: the table goes in before the
engine starts, stays in place when the engine crashes or the tunnel drops, and
is removed only by an explicit disconnect or when the user turns it off. While
it is engaged nothing can leave the machine around the tunnel.

Security-sensitive: this module emits root firewall rules. Every value that
reaches the ruleset is validated as an interface name or an IP network first,
so data read from the user-owned database can never inject nft syntax.
"""

import ipaddress
import re
import shutil
import subprocess

from pvpn_cli.split.model import FWMARK, LAN_V4, LAN_V6

NFT_TABLE = "pvpn_killswitch"
_IFACE_RE = re.compile(r"[A-Za-z0-9_.:-]{1,15}")
_NFT_TIMEOUT = 15


class KillSwitchError(RuntimeError):
    """The kill switch rules could not be applied."""


def nft_binary():
    return shutil.which("nft")


def _networks(items):
    """Split addresses into normalised IPv4 and IPv6 networks, dropping junk."""
    v4, v6 = [], []
    for item in items or ():
        try:
            network = ipaddress.ip_network(str(item).strip(), strict=False)
        except ValueError:
            continue
        target = v4 if network.version == 4 else v6
        text = str(network)
        if text not in target:
            target.append(text)
    return v4, v6


def _nft_set(values):
    return "{ " + ", ".join(values) + " }"


def build_ruleset(tun_iface, endpoint_ips, allow_lan=False, bypass_ips=(), allow_split_mark=True):
    """Return an nft script that atomically replaces the kill switch table."""
    if not isinstance(tun_iface, str) or not _IFACE_RE.fullmatch(tun_iface):
        raise KillSwitchError("Invalid VPN interface name")
    endpoint_v4, endpoint_v6 = _networks(endpoint_ips)
    if not endpoint_v4 and not endpoint_v6:
        raise KillSwitchError("The kill switch needs the VPN entry address")
    bypass_v4, bypass_v6 = _networks(bypass_ips)

    rules = [
        'oifname "lo" accept',
        # oifname matches by name, so the rule already covers the TUN device
        # the engine creates after the table is installed.
        f'oifname "{tun_iface}" accept',
    ]
    # The encrypted tunnel itself travels over the physical link.
    if endpoint_v4:
        rules.append(f"ip daddr {_nft_set(endpoint_v4)} accept")
    if endpoint_v6:
        rules.append(f"ip6 daddr {_nft_set(endpoint_v6)} accept")
    # Keep the physical link alive: DHCP leases and IPv6 neighbour discovery.
    rules += [
        "udp sport 68 udp dport 67 accept",
        "udp sport 546 udp dport 547 accept",
        "icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept",
    ]
    if allow_split_mark:
        # Applications excluded by split tunneling are marked in the mangle
        # hook, which runs before this filter hook.
        rules.append(f"meta mark {FWMARK:#x} accept")
    if bypass_v4:
        rules.append(f"ip daddr {_nft_set(bypass_v4)} accept")
    if bypass_v6:
        rules.append(f"ip6 daddr {_nft_set(bypass_v6)} accept")
    if allow_lan:
        rules.append(f"ip daddr {_nft_set(LAN_V4)} accept")
        rules.append(f"ip6 daddr {_nft_set(LAN_V6)} accept")

    body = "\n".join(f"    {rule}" for rule in rules)
    # Declaring and then deleting the table makes the replacement a single
    # transaction: a reconnect never passes through a moment without rules.
    return (
        f"table inet {NFT_TABLE} {{}}\n"
        f"delete table inet {NFT_TABLE}\n"
        f"table inet {NFT_TABLE} {{\n"
        "  chain output {\n"
        "    type filter hook output priority 0; policy drop;\n"
        f"{body}\n"
        "  }\n"
        "}\n"
    )


def _command(args, elevate):
    nft = nft_binary()
    if not nft:
        raise KillSwitchError("nft was not found; install nftables to use the kill switch")
    command = [nft] + list(args)
    return elevate(command) if elevate else command


def engage(tun_iface, endpoint_ips, allow_lan=False, bypass_ips=(), elevate=None, allow_split_mark=True):
    """Install or refresh the kill switch. Raises KillSwitchError on failure."""
    ruleset = build_ruleset(tun_iface, endpoint_ips, allow_lan, bypass_ips, allow_split_mark)
    try:
        result = subprocess.run(
            _command(["-f", "-"], elevate),
            input=ruleset,
            capture_output=True,
            text=True,
            timeout=_NFT_TIMEOUT,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise KillSwitchError(f"nft could not be run: {exc}") from exc
    if result.returncode != 0:
        details = (result.stderr or result.stdout or "").strip()
        raise KillSwitchError("nft rejected the kill switch rules" + (f": {details}" if details else ""))


def release(elevate=None):
    """Remove the kill switch. Returns True when a table was actually removed."""
    try:
        result = subprocess.run(
            _command(["delete", "table", "inet", NFT_TABLE], elevate),
            capture_output=True,
            text=True,
            timeout=_NFT_TIMEOUT,
        )
    except KillSwitchError:
        return False
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def is_engaged(elevate=None):
    """Return whether the kill switch table is present (needs CAP_NET_ADMIN)."""
    try:
        result = subprocess.run(
            _command(["list", "table", "inet", NFT_TABLE], elevate),
            capture_output=True,
            text=True,
            timeout=_NFT_TIMEOUT,
        )
    except (KillSwitchError, OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0
