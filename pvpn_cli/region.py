"""Where this machine appears to be, judged from local settings only (RegionUtils.kt)."""

import os


def get_country_from_locale():
    """Extracts country code from system locale."""
    try:
        import locale
        loc, _ = locale.getdefaultlocale()
        if loc:
            # Handle formats like 'ru_RU', 'en_US.UTF-8', 'ru'
            parts = loc.replace(".", "_").split("_")
            for p in parts:
                if len(p) == 2 and p.isupper():
                    return p.upper()
            # If only language is given (e.g. 'ru'), we can't be 100% sure but 'RU' is a good guess
            if len(parts[0]) == 2:
                lang_to_country = {"ru": "RU", "uk": "UA", "be": "BY", "kk": "KZ", "en": "US"}
                return lang_to_country.get(parts[0].lower())
    except:
        pass
    return None

def get_country_from_timezone():
    """
    Tries to guess the country code from the system timezone.
    Returns ISO country code (e.g. 'US', 'RU') or 'US' as fallback.
    """
    try:
        # 1. Try to read from /etc/timezone (Linux)
        tz = ""
        if os.path.exists("/etc/timezone"):
            with open("/etc/timezone", "r") as f:
                tz = f.read().strip()
        # 2. Try to read from symlink /etc/localtime
        elif os.path.islink("/etc/localtime"):
            tz = os.path.realpath("/etc/localtime").split("zoneinfo/")[-1]

        if not tz:
            # Fallback for other systems or if detection fails
            import time
            tz = time.tzname[0]

        # Mapping common timezones to country codes
        # Expanded to include many more regions
        mapping = {
            # Russia
            "Europe/Moscow": "RU", "Europe/Kaliningrad": "RU", "Europe/Samara": "RU",
            "Europe/Volgograd": "RU", "Europe/Saratov": "RU", "Europe/Ulyanovsk": "RU",
            "Europe/Astrakhan": "RU", "Europe/Kirov": "RU", "Asia/Yekaterinburg": "RU",
            "Asia/Omsk": "RU", "Asia/Novosibirsk": "RU", "Asia/Barnaul": "RU",
            "Asia/Tomsk": "RU", "Asia/Novokuznetsk": "RU", "Asia/Krasnoyarsk": "RU",
            "Asia/Irkutsk": "RU", "Asia/Chita": "RU", "Asia/Yakutsk": "RU",
            "Asia/Khandyga": "RU", "Asia/Vladivostok": "RU", "Asia/Ust-Nera": "RU",
            "Asia/Magadan": "RU", "Asia/Sakhalin": "RU", "Asia/Srednekolymsk": "RU",
            "Asia/Anadyr": "RU", "Asia/Kamchatka": "RU", "Moscow": "RU", "MSK": "RU",

            # Europe
            "Europe/London": "GB", "Europe/Dublin": "IE", "Europe/Paris": "FR",
            "Europe/Berlin": "DE", "Europe/Rome": "IT", "Europe/Madrid": "ES",
            "Europe/Amsterdam": "NL", "Europe/Brussels": "BE", "Europe/Zurich": "CH",
            "Europe/Vienna": "AT", "Europe/Warsaw": "PL", "Europe/Prague": "CZ",
            "Europe/Budapest": "HU", "Europe/Stockholm": "SE", "Europe/Oslo": "NO",
            "Europe/Copenhagen": "DK", "Europe/Helsinki": "FI", "Europe/Athens": "GR",
            "Europe/Istanbul": "TR", "Europe/Kiev": "UA", "Europe/Bucharest": "RO",
            "Europe/Sofia": "BG", "Europe/Belgrade": "RS", "Europe/Bratislava": "SK",
            "Europe/Ljubljana": "SI", "Europe/Zagreb": "HR", "Europe/Tallinn": "EE",
            "Europe/Riga": "LV", "Europe/Vilnius": "LT", "Europe/Minsk": "BY",
            "Europe/Chisinau": "MD", "GMT": "GB", "BST": "GB", "CET": "DE", "EET": "FI",

            # North America
            "America/New_York": "US", "America/Chicago": "US", "America/Denver": "US",
            "America/Los_Angeles": "US", "America/Phoenix": "US", "America/Anchorage": "US",
            "America/Honolulu": "US", "America/Toronto": "CA", "America/Vancouver": "CA",
            "America/Mexico_City": "MX", "EST": "US", "EDT": "US", "CST": "US", "CDT": "US",
            "MST": "US", "MDT": "US", "PST": "US", "PDT": "US",

            # Asia
            "Asia/Tokyo": "JP", "Asia/Seoul": "KR", "Asia/Shanghai": "CN",
            "Asia/Hong_Kong": "HK", "Asia/Singapore": "SG", "Asia/Dubai": "AE",
            "Asia/Bangkok": "TH", "Asia/Jakarta": "ID", "Asia/Ho_Chi_Minh": "VN",
            "Asia/Manila": "PH", "Asia/Kuala_Lumpur": "MY", "Asia/Taipei": "TW",
            "Asia/Jerusalem": "IL", "Asia/Riyadh": "SA", "Asia/Tehran": "IR",

            # Australia & Oceania
            "Australia/Sydney": "AU", "Australia/Melbourne": "AU", "Australia/Perth": "AU",
            "Australia/Brisbane": "AU", "Australia/Adelaide": "AU", "Pacific/Auckland": "NZ",

            # South America
            "America/Sao_Paulo": "BR", "America/Buenos_Aires": "AR", "America/Santiago": "CL",
            "America/Bogota": "CO", "America/Lima": "PE"
        }

        country = mapping.get(tz)
        if not country:
            # Try partial match (e.g. if tz is "Europe/Volgograd (MSK+0)")
            for key in mapping:
                if key in tz:
                    return mapping[key]

        return country or get_country_from_locale() or "US"
    except:
        return get_country_from_locale() or "US"


def is_russian_region():
    """RegionUtils.isRussianRegion: Russian timezone or Russian locale."""
    try:
        return get_country_from_timezone() == "RU" or get_country_from_locale() == "RU"
    except Exception:
        return False
