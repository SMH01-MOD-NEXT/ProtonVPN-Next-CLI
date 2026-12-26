"""Tests for the desktop update check."""

import contextlib
import http.client
import io
import json
import os
import shutil
import tempfile
import unittest
import urllib.error
from unittest import mock

os.environ.setdefault("PVPN_DISABLE_SENTRY", "1")

from pvpn_cli import api as api_module
from pvpn_cli import update_check as uc
from pvpn_cli.database import Database


def release(tag, description="", **extra):
    return {"tag_name": tag, "description": description, **extra}


class FakeResponse(io.BytesIO):
    def __init__(self, body, content_type="application/json"):
        super().__init__(body)
        self.headers = {"Content-Type": content_type}


class Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now


class Fetch:
    def __init__(self, releases=()):
        self.releases = list(releases)
        self.error = None
        self.calls = 0

    def __call__(self):
        self.calls += 1
        if self.error:
            raise self.error
        return self.releases


class VersionTest(unittest.TestCase):
    def test_release_tags_and_versions(self):
        self.assertEqual((1, 2, 3), uc.parse_version("v1.2.3"))
        self.assertEqual((1, 2, 0), uc.parse_version("1.2"))
        for text in ("", None, "1", "v1.2.0-rc1", "1.2.3.4", "1.2.3\n", "nightly"):
            self.assertIsNone(uc.parse_version(text), text)


class NewestUpdateTest(unittest.TestCase):
    def test_nothing_published(self):
        self.assertIsNone(uc.newest_update([], "1.1.0"))

    def test_current_and_older_releases_are_not_offered(self):
        self.assertIsNone(uc.newest_update([release("v1.1.0"), release("v1.0.9")], "1.1.0"))

    def test_highest_version_wins_regardless_of_order(self):
        update = uc.newest_update(
            [release("v1.2.0", "two"), release("v1.10.0", "  ten  "), release("v1.9.0")], "1.1.0")
        self.assertEqual(
            {"version": "1.10.0", "changelog": "ten", "url": uc.RELEASE_PAGE_URL + "v1.10.0", "force": False},
            update)

    def test_upcoming_releases_pre_releases_and_garbage_are_skipped(self):
        releases = [release("v2.0.0", upcoming_release=True), release("v1.5.0-beta"), release("../x"),
                    {"description": "no tag"}, "text", None]
        self.assertIsNone(uc.newest_update(releases, "1.1.0"))

    def test_the_server_cannot_choose_the_link(self):
        update = uc.newest_update(
            [release("1.2.0", _links={"self": "https://evil.example"})], "1.1.0")
        self.assertEqual(uc.RELEASE_PAGE_URL + "1.2.0", update["url"])

    def test_forced_release_stays_forced_after_a_later_optional_one(self):
        releases = [release("v1.3.0", "optional"), release("v1.2.0", "urgent " + uc.FORCE_MARKER)]
        update = uc.newest_update(releases, "1.1.0")
        self.assertTrue(update["force"])
        self.assertEqual(("1.3.0", "optional"), (update["version"], update["changelog"]))
        self.assertFalse(uc.newest_update(releases, "1.2.0")["force"])

    def test_marker_is_not_part_of_the_changelog(self):
        update = uc.newest_update([release("v1.2.0", uc.FORCE_MARKER + "\nFixes")], "1.1.0")
        self.assertEqual("Fixes", update["changelog"])

    def test_changelog_is_bounded(self):
        update = uc.newest_update([release("v1.2.0", "a" * 20000)], "1.1.0")
        self.assertEqual(uc.MAX_CHANGELOG_CHARS, len(update["changelog"]))

    def test_unknown_current_version_is_an_error(self):
        with self.assertRaises(ValueError):
            uc.newest_update([], "dev")


class FetchReleasesTest(unittest.TestCase):
    def fetch(self, body, content_type="application/json"):
        requests = []

        def opener(request, timeout):
            requests.append((request.full_url, timeout))
            return FakeResponse(body, content_type)

        result = uc.fetch_releases(opener)
        self.assertEqual([(uc.RELEASES_API_URL, uc.TIMEOUT_SECONDS)], requests)
        return result

    def test_list_is_returned(self):
        self.assertEqual([release("v1.0.0")], self.fetch(json.dumps([release("v1.0.0")]).encode()))

    def test_block_pages_and_wrong_shapes_are_rejected(self):
        for body, content_type in ((b"<html>", "text/html"), (b"{}", "application/json"),
                                   (b"not json", "application/json")):
            with self.assertRaises(ValueError, msg=body):
                self.fetch(body, content_type)

    def test_oversized_answer_is_rejected(self):
        with self.assertRaises(ValueError):
            self.fetch(b" " * (uc.MAX_RESPONSE_BYTES + 1))


class UpdateCheckerTest(unittest.TestCase):
    def setUp(self):
        self.fetch = Fetch([release("v1.2.0")])
        self.clock = Clock()
        self.checker = uc.UpdateChecker(self.fetch, self.clock)

    def check(self, frequency="daily", **kwargs):
        return self.checker.check("1.1.0", frequency, **kwargs)

    def test_automatic_checks_follow_the_frequency(self):
        for frequency, interval in uc.INTERVAL_SECONDS.items():
            self.setUp()
            self.assertEqual("1.2.0", self.check(frequency)["version"])
            self.clock.now += interval - 1
            self.assertEqual("1.2.0", self.check(frequency)["version"])
            self.assertEqual(1, self.fetch.calls, frequency)
            self.clock.now += 1
            self.check(frequency)
            self.assertEqual(2, self.fetch.calls, frequency)

    def test_clock_set_backwards_checks_again(self):
        self.check()
        self.clock.now -= 60
        self.check()
        self.assertEqual(2, self.fetch.calls)

    def test_disabled_makes_no_automatic_requests(self):
        self.assertIsNone(self.check("disabled"))
        self.assertEqual(0, self.fetch.calls)

    def test_manual_check_always_asks_the_server(self):
        self.check("disabled", manual=True)
        self.check("disabled", manual=True)
        self.assertEqual(2, self.fetch.calls)

    def test_failure_is_reported_and_retried(self):
        for error in (urllib.error.URLError("offline"), TimeoutError(), ValueError("html"),
                      http.client.IncompleteRead(b"")):
            self.setUp()
            self.fetch.error = error
            with self.assertRaises(uc.UpdateCheckError):
                self.check()
            self.fetch.error = None
            self.assertEqual("1.2.0", self.check()["version"])
            self.assertEqual(2, self.fetch.calls)


class UpdateApiTest(unittest.TestCase):
    def setUp(self):
        config_dir = tempfile.mkdtemp(prefix="pvpn-update-")
        self.addCleanup(shutil.rmtree, config_dir, ignore_errors=True)
        self.fetch = Fetch([release("v1.2.0", "Fixes")])
        for patcher in (mock.patch.dict(os.environ, {"PVPN_CONFIG_DIR": config_dir}),
                        mock.patch.object(api_module, "global_api_token", None),
                        mock.patch.object(api_module, "update_checker", uc.UpdateChecker(self.fetch))):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.client = api_module.app.test_client()

    def post(self, body):
        with contextlib.redirect_stdout(io.StringIO()):
            return self.client.post("/api/updates/check", json=body)

    def test_update_is_reported(self):
        payload = self.post({"version": "1.1.0"}).get_json()
        self.assertTrue(payload["success"])
        self.assertEqual("1.2.0", payload["update"]["version"])

    def test_stored_frequency_is_honoured(self):
        Database().set_setting("ota_check_frequency", "disabled")
        self.assertIsNone(self.post({"version": "1.1.0"}).get_json()["update"])
        self.assertEqual(0, self.fetch.calls)
        self.assertIsNotNone(self.post({"version": "1.1.0", "manual": True}).get_json()["update"])

    def test_version_is_required(self):
        for body in ({}, {"version": "dev"}, []):
            self.assertEqual(400, self.post(body).status_code, body)
        self.assertEqual(0, self.fetch.calls)

    def test_unreachable_server(self):
        self.fetch.error = urllib.error.URLError("offline")
        response = self.post({"version": "1.1.0", "manual": True})
        self.assertEqual(502, response.status_code)
        self.assertEqual("update_check_failed", response.get_json()["code"])


if __name__ == "__main__":
    unittest.main()
