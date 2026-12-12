"""NetShield commands: DNS filtering of malware, ads, trackers and adult sites."""

import os
import sys
import time

from pvpn_cli import netshield
from pvpn_cli.database import Database

from pvpn_cli.cli.colors import Colors
from pvpn_cli.cli.config import get_config_dir


CATEGORY_LABELS = {
    netshield.MALWARE: "Malware",
    netshield.ADS: "Ads",
    netshield.TRACKERS: "Trackers",
    netshield.ADULT: "Adult content",
    netshield.CUSTOM: "Custom rules",
}
LEVEL_LABELS = {
    netshield.LEVEL_MALWARE: "Block malware",
    netshield.LEVEL_ADS_TRACKERS: "Block malware, ads and trackers",
    netshield.LEVEL_ADS_TRACKERS_ADULT: "Block malware, ads, trackers and adult content",
}
MAX_IMPORT_BYTES = netshield.MAX_LIST_BYTES


def _fail(message):
    print(f"{Colors.FAIL}[ERROR]{Colors.ENDC} {message}")
    sys.exit(1)


def _tunnel_running():
    return os.path.exists(os.path.join(get_config_dir(), "routing_state.json"))


def _reconnect_hint():
    if _tunnel_running():
        print(f"{Colors.WARNING}[NOTE]{Colors.ENDC} Reconnect the VPN to apply the change.")


def _format_time(timestamp):
    if not timestamp:
        return "never"
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(timestamp))


def _format_bytes(value):
    size = float(value)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GB"


def _print_failures(failures):
    for category, reason in sorted(failures.items()):
        label = CATEGORY_LABELS.get(category, category)
        print(f"{Colors.WARNING}[WARNING]{Colors.ENDC} {label}: {reason}. The previous list is kept.")


def _run_update(db, required=True):
    print("-> Downloading NetShield filter lists...")
    try:
        result = netshield.update_lists(db)
    except netshield.NetShieldError as exc:
        _print_failures(netshield.stored_failures(db))
        if required:
            _fail(f"NetShield update failed: {exc}")
        print(f"{Colors.WARNING}[WARNING]{Colors.ENDC} NetShield update failed: {exc}")
        return None
    print(f"{Colors.OKGREEN}[SUCCESS]{Colors.ENDC} {result['domain_count']} domains in the filter lists.")
    _print_failures(result["failures"])
    return result


def _print_status(db):
    state = netshield.state_payload(db)
    lists = state["lists"]
    if state["enabled"]:
        print(f"NetShield: {Colors.OKGREEN}ON{Colors.ENDC} ({LEVEL_LABELS[state['level']]})")
    else:
        print(f"NetShield: {Colors.WARNING}OFF{Colors.ENDC}")
    print(f"Lists updated: {_format_time(lists['updated_at'])}")
    print(f"Domains: {lists['domain_count']}, custom rules: {lists['custom_domain_count']}")
    _print_failures(lists["failures"])
    if state["enabled"] and lists["needs_update"]:
        print("Run 'netshield update' to download the current lists.")
    if state["enabled"] and _tunnel_running():
        counts = netshield.engine_block_counts()
        if counts is not None:
            stats = netshield.stats_summary(counts)
            print(f"Blocked this session: malware {stats['malware_blocked']}, "
                  f"ads {stats['ads_blocked']}, trackers {stats['trackers_blocked']} "
                  f"(about {_format_bytes(stats['saved_bytes'])} saved)")


def _print_sources(db):
    state = netshield.state_payload(db)
    for entry in state["categories"]:
        if entry["custom_url"]:
            source = f"custom URL {entry['custom_url']}"
        elif entry["preset_id"]:
            source = f"preset {entry['preset_id']}"
        else:
            source = "default"
        print(f"{Colors.BOLD}{CATEGORY_LABELS[entry['category']]}{Colors.ENDC} ({entry['category']}): {source}")
        print(f"  {entry['url']}")
        print(f"  Presets: {', '.join(preset['id'] for preset in entry['presets'])}")
    print(f"Presets for every category: {', '.join(preset['id'] for preset in state['universal_presets'])}")


def _apply_sources(db, config):
    netshield.save_sources(db, config)
    print("-> NetShield list selection saved.")
    if netshield.is_enabled(db):
        _run_update(db, required=False)
        _reconnect_hint()


def _read_import(path):
    if path == "-":
        content = sys.stdin.read(MAX_IMPORT_BYTES + 1)
    else:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                content = handle.read(MAX_IMPORT_BYTES + 1)
        except OSError as exc:
            _fail(f"Cannot read {path}: {exc.strerror or exc}")
    if len(content) > MAX_IMPORT_BYTES:
        _fail("The file is too large.")
    return content


def _do_custom(args, db):
    action = getattr(args, "custom_action", None) or "show"
    try:
        if action == "show":
            domains = sorted(netshield.custom_domains())
            print(f"Custom rules: {len(domains)}")
            for domain in domains[:50]:
                print(f"  {domain}")
            if len(domains) > 50:
                print(f"  ... and {len(domains) - 50} more")
            return
        if action == "clear":
            netshield.clear_custom()
            print("-> Custom rules removed.")
        elif action == "add":
            count = netshield.import_custom("\n".join(args.domains))
            print(f"-> Custom rules: {count} domains.")
        elif action == "import":
            count = netshield.import_custom(_read_import(args.path), replace=args.replace)
            print(f"-> Custom rules: {count} domains.")
        elif action == "url":
            count = netshield.import_custom_from_url(args.url, replace=args.replace)
            print(f"-> Custom rules: {count} domains.")
    except netshield.NetShieldError as exc:
        _fail(str(exc).capitalize())
    if netshield.is_enabled(db):
        _reconnect_hint()


def do_netshield(args):
    db = Database()
    action = getattr(args, "netshield_action", None) or "status"

    if action == "status":
        _print_status(db)
    elif action == "on":
        if args.level:
            db.set_setting(netshield.KEY_LEVEL, args.level)
        db.set_setting(netshield.KEY_ENABLED, "true")
        print(f"-> NetShield is ON: {LEVEL_LABELS[netshield.current_level(db)]}.")
        if netshield.needs_update(db):
            _run_update(db, required=False)
        _reconnect_hint()
    elif action == "off":
        db.set_setting(netshield.KEY_ENABLED, "false")
        print("-> NetShield is OFF.")
        _reconnect_hint()
    elif action == "level":
        db.set_setting(netshield.KEY_LEVEL, args.level)
        print(f"-> NetShield level: {LEVEL_LABELS[args.level]}.")
        if netshield.is_enabled(db):
            if netshield.needs_update(db):
                _run_update(db, required=False)
            _reconnect_hint()
    elif action == "update":
        _run_update(db)
        if netshield.is_enabled(db):
            _reconnect_hint()
    elif action == "sources":
        _print_sources(db)
    elif action == "source":
        config = netshield.load_sources(db)
        try:
            if args.value == "default":
                config = netshield.reset_category(config, args.category)
            elif netshield.get_preset(args.value):
                config = netshield.with_preset(config, args.category, args.value)
            else:
                config = netshield.with_custom_url(config, args.category, args.value)
        except netshield.NetShieldError as exc:
            _fail(str(exc).capitalize())
        _apply_sources(db, config)
    elif action == "apply-all":
        try:
            config = netshield.apply_to_all(netshield.load_sources(db), args.preset)
        except netshield.NetShieldError as exc:
            _fail(str(exc).capitalize())
        _apply_sources(db, config)
    elif action == "reset":
        _apply_sources(db, netshield.empty_sources())
    elif action == "custom":
        _do_custom(args, db)


def add_netshield_parser(subparsers):
    parser = subparsers.add_parser(
        "netshield", help="Block malware, ads, trackers and adult sites with DNS filtering"
    )
    sub = parser.add_subparsers(dest="netshield_action")
    sub.add_parser("status", help="Show NetShield state, lists and blocked counts")
    on_parser = sub.add_parser("on", help="Turn NetShield on (downloads the lists if needed)")
    on_parser.add_argument("--level", choices=netshield.LEVELS, help="Protection level")
    sub.add_parser("off", help="Turn NetShield off")
    level_parser = sub.add_parser("level", help="Set the protection level")
    level_parser.add_argument("level", choices=netshield.LEVELS)
    sub.add_parser("update", help="Download the filter lists now")
    sub.add_parser("sources", help="Show the list used for every category and the presets")
    source_parser = sub.add_parser("source", help="Choose the list for one category")
    source_parser.add_argument("category", choices=netshield.DOWNLOADABLE_CATEGORIES)
    source_parser.add_argument("value", help="Preset id, list URL, or 'default'")
    all_parser = sub.add_parser("apply-all", help="Use one preset for every category it covers")
    all_parser.add_argument("preset", help="Preset id (see 'netshield sources')")
    sub.add_parser("reset", help="Use the default list for every category")

    custom_parser = sub.add_parser("custom", help="Manage your own blocked domains")
    custom_sub = custom_parser.add_subparsers(dest="custom_action")
    custom_sub.add_parser("show", help="List your blocked domains")
    add_parser = custom_sub.add_parser("add", help="Block one or more domains")
    add_parser.add_argument("domains", nargs="+")
    import_parser = custom_sub.add_parser("import", help="Import a hosts or adblock file ('-' reads stdin)")
    import_parser.add_argument("path")
    import_parser.add_argument("--replace", action="store_true", help="Replace instead of merging")
    url_parser = custom_sub.add_parser("url", help="Import a list from a URL")
    url_parser.add_argument("url")
    url_parser.add_argument("--replace", action="store_true", help="Replace instead of merging")
    custom_sub.add_parser("clear", help="Remove all your blocked domains")
    return parser
