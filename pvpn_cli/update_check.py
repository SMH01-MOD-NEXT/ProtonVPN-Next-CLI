"""Update check of the desktop client (Android's UpdateRepository.kt and OTAUpdateManager.kt).

Android reads an update manifest from the project's server; the desktop client reads the
releases of its own GitLab repository instead. Nothing is downloaded or installed here:
deb, rpm, Arch, Nix and Windows each install differently, so the GUI only opens the
release page.
"""

import http.client
import json
import re
import threading
import time
import urllib.request

# The only place that names the update source.
RELEASES_API_URL = "https://gitlab.com/api/v4/projects/vpn-next-group%2Fpvpn-next-desktop/releases"
# Page links are built from the validated tag, never taken from the server's answer.
RELEASE_PAGE_URL = "https://gitlab.com/vpn-next-group/pvpn-next-desktop/-/releases/"
# Release notes carrying this marker make the update mandatory (UpdateInfo.force on Android).
# It is an HTML comment, so GitLab does not show it.
FORCE_MARKER = "<!-- force-update -->"

TIMEOUT_SECONDS = 10
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_CHANGELOG_CHARS = 8000

# The repeat intervals of OTAUpdateManager.scheduleUpdateCheck().
INTERVAL_SECONDS = {"hourly": 3600, "daily": 86400, "weekly": 7 * 86400, "monthly": 30 * 86400}

_VERSION = re.compile(r"v?([0-9]{1,6})\.([0-9]{1,6})(?:\.([0-9]{1,6}))?")


class UpdateCheckError(Exception):
    """The list of releases could not be obtained."""


def parse_version(text):
    """(major, minor, patch) of a version or release tag such as "v1.2.0", else None.

    Pre-release tags ("v1.2.0-rc1") are deliberately not versions: they are not offered.
    """
    match = _VERSION.fullmatch(str(text or ""))
    if not match:
        return None
    return tuple(int(part or 0) for part in match.groups())


def fetch_releases(opener=urllib.request.urlopen):
    request = urllib.request.Request(
        RELEASES_API_URL, headers={"Accept": "application/json", "User-Agent": "pvpn-next"}
    )
    with opener(request, timeout=TIMEOUT_SECONDS) as response:
        # Captive portals and ISP block pages answer with HTML.
        if "application/json" not in response.headers.get("Content-Type", "").lower():
            raise ValueError("the update server did not answer with JSON")
        body = response.read(MAX_RESPONSE_BYTES + 1)
    if len(body) > MAX_RESPONSE_BYTES:
        raise ValueError("the update server's answer is too large")
    releases = json.loads(body)
    if not isinstance(releases, list):
        raise ValueError("the update server did not answer with a list of releases")
    return releases


def newest_update(releases, current_version):
    """The newest published release above current_version, or None."""
    current = parse_version(current_version)
    if current is None:
        raise ValueError("unknown application version")
    newer = []
    for release in releases:
        if not isinstance(release, dict) or release.get("upcoming_release"):
            continue
        version = parse_version(release.get("tag_name"))
        if version is not None and version > current:
            newer.append((version, release["tag_name"], str(release.get("description") or "")))
    if not newer:
        return None
    _, tag, notes = max(newer, key=lambda item: item[0])
    return {
        "version": tag.removeprefix("v"),
        "changelog": notes.replace(FORCE_MARKER, "").strip()[:MAX_CHANGELOG_CHARS],
        "url": RELEASE_PAGE_URL + tag,
        # A mandatory release stays mandatory when a later optional one follows it.
        "force": any(FORCE_MARKER in description for _, _, description in newer),
    }


class UpdateChecker:
    """Remembers the last answer, so automatic checks follow the chosen frequency."""

    def __init__(self, fetch=fetch_releases, clock=time.time):
        self._fetch = fetch
        self._clock = clock
        self._lock = threading.Lock()
        self._releases = []
        self._checked_at = None

    def check(self, current_version, frequency, manual=False):
        """The update to offer, or None.

        An automatic check reaches the server once per frequency interval and never while
        the checks are disabled; otherwise it answers from the last result. A failed
        request raises and is retried by the next call.
        """
        with self._lock:
            if manual or self._is_due(frequency):
                try:
                    self._releases = self._fetch()
                except (OSError, ValueError, http.client.HTTPException) as exc:
                    raise UpdateCheckError(str(exc)) from exc
                self._checked_at = self._clock()
            return newest_update(self._releases, current_version)

    def _is_due(self, frequency):
        if frequency == "disabled":
            return False
        if self._checked_at is None:
            return True
        interval = INTERVAL_SECONDS.get(frequency, INTERVAL_SECONDS["daily"])
        # Wall-clock time counts suspend; a clock set backwards makes the check due.
        return not 0 <= self._clock() - self._checked_at < interval
