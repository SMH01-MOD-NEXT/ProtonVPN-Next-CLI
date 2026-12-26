"""Setup wizard and privilege management commands."""

import os
import platform
import subprocess
import sys

from pvpn_cli.cli.commands.auth import do_guest_login, do_login, do_register_cert
from pvpn_cli.cli.commands.servers import do_fetch_locale, do_fetch_servers
from pvpn_cli.cli.commands.settings import do_set_bypass


def do_grant_privileges():
    """Keep the old command as a safe migration notice; never write sudoers."""
    print("The insecure NOPASSWD setup has been removed.")
    print("Install the restricted system service instead:")
    print("  sudo pvpn-next install-service --user \"$USER\"")
    print("or use doas/run0 in place of sudo for the one-time installation.")

def do_autosetup(proxy_override=None):
    print("=== PVPN-Next Auto-Setup ===\n")
    
    if proxy_override:
        print(f"-> Using provided API bypass strategy: {proxy_override}")
        do_set_bypass(proxy_override)
    else:
        print("Is access to Proton API blocked in your network?")
        print("Select an API bypass strategy:")
        print("0. None (Direct Connection)")
        print("1. Cloudflare Proxy (--proxy-cf)")
        print("2. Proton Mirrors via DoH (--proxy-mirrors)")
        print("3. Event - temporary bypass (--proxy-event)")
        print("   Own SOCKS5/HTTPS proxy: 'pvpn-next bypass-proxy HOST PORT', then 'pvpn-next set-bypass custom'")
        print("   ByeDPI: 'pvpn-next set-bypass byedpi'")
        choices = {"0": "off", "1": "cloudflare", "2": "mirrors", "3": "event"}

        while True:
            choice = input("\nEnter your choice (0-3) [0]: ").strip() or "0"
            if choice in choices:
                do_set_bypass(choices[choice])
                break
            print("Invalid choice. Please enter a number between 0 and 3.")

    print("\nSelect Login Method:")
    print("1. Guest Login (Anonymous)")
    print("2. User Login (Proton Account)")
    while True:
        login_choice = input("Enter your choice (1-2) [1]: ").strip()
        if not login_choice:
            login_choice = "1"
        if login_choice in ["1", "2"]:
            break
        print("Invalid choice. Please enter 1 or 2.")

    print(f"\n-> [1/4] Executing {'guest' if login_choice == '1' else 'user'} login...")
    try:
        if login_choice == "1":
            do_guest_login()
        else:
            do_login()
    except SystemExit as e:
        if e.code != 0:
            return

    print("\n-> [2/4] Registering VPN certificate...")
    try:
        do_register_cert()
    except SystemExit as e:
        if e.code != 0:
            return

    print("\n-> [3/4] Fetching servers list...")
    try:
        do_fetch_servers()
    except SystemExit as e:
        if e.code != 0:
            return

    print("\n-> [4/4] Fetching localized data...")
    import locale
    lang = "en"
    try:
        import sys
        if sys.platform == 'win32':
            import ctypes
            win_lang = locale.windows_locale.get(ctypes.windll.kernel32.GetUserDefaultUILanguage())
            if win_lang:
                lang = win_lang.split('_')[0]
        else:
            loc = locale.getlocale()[0]
            if loc:
                lang = loc.split('_')[0]
    except Exception:
        pass
    
    try:
        do_fetch_locale(lang)
    except Exception:
        pass
        
    print("\n=== Auto-Setup Complete ===")
    print("You can now connect using: connect <server_name>")
