"""Country spoofing for Proton API requests.

Port of the Android feature (SettingsManager.kt spoof_country_* keys and the
x-pm-country handling in NetworkModule.kt): when enabled, every Proton API
request carries an x-pm-country header with the chosen ISO 3166-1 alpha-2 code,
so the API answers as if the client were in that country. "Null spoof" sends no
header at all.

The desktop keeps the master switch under the existing "spoof_country" key; the
null mode and the code use the Android key names.

Security note: the code ends up in an HTTP header, so only two ASCII letters are
ever stored or sent. Anything else (Cyrillic look-alikes, CR/LF, digits) is
rejected instead of being forwarded.
"""
import urllib.parse
from typing import Optional

KEY_ENABLED = "spoof_country"
KEY_NULL = "spoof_country_null"
KEY_CODE = "spoof_country_code"
HEADER = "x-pm-country"

CODE_LENGTH = 2


def _is_true(value) -> bool:
    return str(value or "").strip().lower() == "true"


def normalize_code(value) -> Optional[str]:
    """Return the stored form of a (possibly partial) country code, or None when invalid.

    Like the Android text field, up to two characters are kept while typing, so
    "" and "U" are valid stored values; only a full two-letter code is sent.
    """
    if value is None:
        return ""
    if not isinstance(value, str):
        return None
    code = value.strip().upper()
    if len(code) > CODE_LENGTH:
        return None
    if not all("A" <= ch <= "Z" for ch in code):
        return None
    return code


def header_value(db) -> Optional[str]:
    """The x-pm-country value to send, or None when no header must be sent."""
    if db is None or not _is_true(db.get_setting(KEY_ENABLED, "false")):
        return None
    if _is_true(db.get_setting(KEY_NULL, "false")):
        return None
    code = normalize_code(db.get_setting(KEY_CODE, ""))
    if not code or len(code) != CODE_LENGTH:
        return None
    return code


def apply(req, db, is_proton_host) -> None:
    """Set or clear x-pm-country on a urllib Request aimed at the Proton API.

    Must run before the API bypass rewrites the URL, because reverse proxies
    change the host. Requests to other hosts are never touched.
    """
    host = urllib.parse.urlsplit(req.full_url).hostname
    if not is_proton_host(host):
        return
    value = header_value(db)
    # urllib stores header names capitalized; drop any stale copy first so a
    # retried request never carries an old country.
    req.remove_header(HEADER.capitalize())
    req.unredirected_hdrs.pop(HEADER.capitalize(), None)
    if value:
        req.add_header(HEADER, value)
