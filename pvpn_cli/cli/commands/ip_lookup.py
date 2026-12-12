"""IP address services: which providers may see this device's address."""

import sys

from pvpn_cli import ip_lookup
from pvpn_cli.database import Database

from pvpn_cli.cli.colors import Colors


# English texts of the Android strings the GUI shows for the same services.
TITLES = {
    "ip_lookup_proton": "Proton (direct API)",
    "ip_lookup_cloudflare": "Cloudflare (project mirrors)",
    "ip_lookup_deno": "Deno (project mirror)",
    "ip_lookup_myip": "MyIP (api.myip.com)",
    "ip_lookup_freeipapi": "FreeIPAPI",
}
DESCRIPTIONS = {
    ip_lookup.KIND_PROTON: "Direct HTTPS, without project mirrors. May not return a location from a VPN exit.",
    ip_lookup.KIND_BUILT_IN: "Operated by this project on third-party infrastructure. The operator and hosting "
                             "provider can see the request IP.",
    ip_lookup.KIND_EVENT: "Published in the cached event configuration. Permission applies to this endpoint only; "
                          "a new address requires a new choice.",
    ip_lookup.KIND_PUBLIC: "Independent third-party IP service. Its operator can see the request IP.",
}


def add_ip_lookup_parser(subparsers):
    parser = subparsers.add_parser("ip-lookup", help="Choose which IP address services may see your address")
    actions = parser.add_subparsers(dest="ip_lookup_action")
    actions.add_parser("list", help="Show the services and which ones are allowed (default)")
    for name, text in (("enable", "Allow"), ("disable", "Stop using")):
        action = actions.add_parser(name, help=f"{text} one or more services")
        action.add_argument("service", nargs="+", help="Service id from 'ip-lookup list' (a unique prefix works)")
    actions.add_parser("check", help="Show the address the allowed services see right now")


def _fail(message):
    print(f"{Colors.FAIL}[ERROR]{Colors.ENDC} {message}")
    sys.exit(1)


def _title(service):
    if service["kind"] == ip_lookup.KIND_EVENT:
        return f"Event: {service['name']}"
    return TITLES.get(service["title_key"], service["id"])


def _resolve(services, wanted):
    ids = [service["id"] for service in services]
    resolved = []
    for raw in wanted:
        if raw in ids:
            resolved.append(raw)
            continue
        matches = [service_id for service_id in ids if service_id.startswith(raw)]
        if len(matches) != 1:
            _fail(f"Unknown or ambiguous service '{raw}'. Run 'ip-lookup list' to see the ids.")
        resolved.append(matches[0])
    return resolved


def _print_list(db):
    services = ip_lookup.catalogue(db)
    enabled = ip_lookup.enabled_ids(db, services)
    print(f"{Colors.HEADER}IP address services{Colors.ENDC}")
    print("Selected services see the source IP of their HTTPS requests, but receive no Proton credentials "
          "or VPN configuration. Requests never deliberately bypass a VPN.")
    for service in services:
        mark = f"{Colors.OKGREEN}[on] {Colors.ENDC}" if service["id"] in enabled else "[off]"
        print(f"  {mark} {_title(service)}  ({service['id']})")
        print(f"        {DESCRIPTIONS[service['kind']]}")
    if not enabled:
        print(f"{Colors.WARNING}[NOTE]{Colors.ENDC} No service is allowed: addresses are not looked up at all.")


def do_ip_lookup(args):
    db = Database()
    action = getattr(args, "ip_lookup_action", None) or "list"
    if action == "list":
        _print_list(db)
    elif action in ("enable", "disable"):
        ids = _resolve(ip_lookup.catalogue(db), args.service)
        try:
            ip_lookup.set_enabled(db, ids, action == "enable")
        except Exception as exc:
            _fail(f"Could not save the choice. Try again. ({exc})")
        _print_list(db)
    elif action == "check":
        if not ip_lookup.enabled_ids(db):
            _fail("No IP address service is allowed. Enable one with 'ip-lookup enable <id>'.")
        found = ip_lookup.fetch_location(db)
        if not found:
            _fail("None of the allowed services answered.")
        ip, country = found
        print(f"-> Address: {ip}" + (f" ({country})" if country else ""))
