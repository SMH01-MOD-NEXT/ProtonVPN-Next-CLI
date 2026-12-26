"""Tests for local NetShield (port of the Android lists, sources and updater).

The Android build shipped the URLhaus hostfile as the default malware list.
abuse.ch retired it (HTTP 410) and the single failing source stopped every
list from updating. These tests keep that from happening on desktop.
"""

import json
import os
import shutil
import socket
import tempfile
import threading
import unittest
from unittest import mock

os.environ["PVPN_DISABLE_SENTRY"] = "1"

from pvpn_cli import netshield as ns

URLHAUS = "https://urlhaus.abuse.ch/downloads/hostfile/"
TIF = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.medium.txt"


class FakeDb:
    def __init__(self, values=None):
        self.values = dict(values or {})

    def get_setting(self, key, default=None):
        return self.values.get(key, default)

    def set_setting(self, key, value):
        self.values[key] = value


def downloader_for(responses):
    """Downloader returning text per URL; exceptions are raised."""
    def download(url):
        value = responses[url]
        if isinstance(value, Exception):
            raise value
        return value
    return download


def all_sources_ok(**overrides):
    responses = {
        ns.DEFAULT_URLS[ns.MALWARE]: "||malware.example^\n",
        ns.DEFAULT_URLS[ns.ADS]: "0.0.0.0 ads.example\n127.0.0.1 shared.example\n",
        ns.DEFAULT_URLS[ns.TRACKERS]: "tracker.example\nshared.example\n",
        ns.DEFAULT_URLS[ns.ADULT]: "0.0.0.0 adult.example\n",
    }
    responses.update(overrides)
    return responses


class ParsingTest(unittest.TestCase):
    def test_reads_hosts_adblock_and_plain_lists(self):
        content = "\n".join([
            "# comment",
            "! adblock comment",
            "0.0.0.0 Hosts.Example.  # trailing",
            "127.0.0.1 localhost",
            "||adblock.example^$third-party",
            "@@||allowed.example^",
            "plain.example",
            "not a domain",
            "::1 ipv6.example",
        ])
        self.assertEqual({"hosts.example", "adblock.example", "plain.example", "ipv6.example"},
                         ns.parse_domains(content))

    def test_protected_service_domains(self):
        self.assertTrue(ns.blocks_protected_domain("google.com"))
        self.assertTrue(ns.blocks_protected_domain("gstatic.com"))
        self.assertFalse(ns.blocks_protected_domain("ads.google.com"))

    def test_url_validation(self):
        self.assertTrue(ns.is_valid_url("https://example.com/list.txt"))
        self.assertTrue(ns.is_valid_url(" http://example.com "))
        for bad in ("", "ftp://example.com/x", "file:///etc/hosts", "https://localhost/x",
                    "https://exa mple.com", "https://example.com/\nx", None, 42):
            self.assertFalse(ns.is_valid_url(bad), bad)


class SourcesTest(unittest.TestCase):
    def test_malware_default_is_hagezi_tif(self):
        self.assertEqual(TIF, ns.DEFAULT_URLS[ns.MALWARE])
        self.assertNotIn("urlhaus", [preset["id"] for preset in ns.PRESETS])
        self.assertFalse(any("urlhaus" in url for url in ns.DEFAULT_URLS.values()))

    def test_saved_urlhaus_selection_falls_back_to_default(self):
        raw = json.dumps({"presets": {"MALWARE": "urlhaus"}, "urls": {"MALWARE": URLHAUS}})
        config = ns.decode_sources(raw)
        self.assertEqual(ns.empty_sources(), config)
        self.assertEqual(TIF, ns.resolve(ns.MALWARE, config))
        # Even if a retired URL slipped into memory it is never downloaded.
        self.assertEqual(TIF, ns.resolve(ns.MALWARE, {"presets": {}, "urls": {ns.MALWARE: URLHAUS}}))

    def test_retired_url_cannot_be_selected(self):
        with self.assertRaisesRegex(ns.NetShieldError, "retired"):
            ns.with_custom_url(ns.empty_sources(), ns.MALWARE, "http://URLHAUS.abuse.ch/downloads/hostfile")

    def test_selection_round_trip_uses_android_layout(self):
        config = ns.with_preset(ns.empty_sources(), ns.ADS, "adguard-dns")
        config = ns.with_custom_url(config, ns.ADULT, "https://lists.example.net/adult.txt")
        raw = ns.encode_sources(config)
        self.assertEqual({"presets": {"ADS": "adguard-dns"},
                          "urls": {"ADULT": "https://lists.example.net/adult.txt"}}, json.loads(raw))
        self.assertEqual(config, ns.decode_sources(raw))

    def test_preset_must_cover_category(self):
        with self.assertRaises(ns.NetShieldError):
            ns.with_preset(ns.empty_sources(), ns.MALWARE, "adaway")
        with self.assertRaises(ns.NetShieldError):
            ns.with_preset(ns.empty_sources(), ns.CUSTOM, "oisd-small")

    def test_apply_to_all_and_reset(self):
        config = ns.apply_to_all(ns.empty_sources(), "oisd-small")
        self.assertEqual({category: "oisd-small" for category in ns.DOWNLOADABLE_CATEGORIES}, config["presets"])
        config = ns.reset_category(config, ns.ADS)
        self.assertEqual(ns.DEFAULT_URLS[ns.ADS], ns.resolve(ns.ADS, config))

    def test_saving_a_selection_forces_a_new_download(self):
        db = FakeDb({ns.KEY_FINGERPRINT: "old", ns.KEY_LAST_ATTEMPT: "123"})
        ns.save_sources(db, ns.empty_sources())
        self.assertEqual("", db.values[ns.KEY_FINGERPRINT])
        self.assertEqual("0", db.values[ns.KEY_LAST_ATTEMPT])


class FetchTest(unittest.TestCase):
    def test_one_failing_source_does_not_stop_the_others(self):
        responses = all_sources_ok(**{ns.DEFAULT_URLS[ns.MALWARE]: ns.NetShieldError("HTTP 410")})
        sources = {category: ns.DEFAULT_URLS[category] for category in ns.DOWNLOADABLE_CATEGORIES}
        lists, failures = ns.fetch_lists(sources, {}, downloader_for(responses))
        self.assertEqual({ns.MALWARE: "HTTP 410"}, failures)
        self.assertEqual({ns.ADS, ns.TRACKERS, ns.ADULT}, set(lists))

    def test_trackers_exclude_ads_and_protected_domains(self):
        responses = all_sources_ok(**{ns.DEFAULT_URLS[ns.ADS]: "ads.example\nshared.example\ngoogle.com\n"})
        sources = {category: ns.DEFAULT_URLS[category] for category in ns.DOWNLOADABLE_CATEGORIES}
        lists, failures = ns.fetch_lists(sources, {}, downloader_for(responses))
        self.assertEqual({}, failures)
        self.assertEqual({"ads.example", "shared.example"}, lists[ns.ADS])
        self.assertEqual({"tracker.example"}, lists[ns.TRACKERS])

    def test_empty_list_is_a_failure(self):
        lists, failures = ns.fetch_lists({ns.MALWARE: "u"}, {}, downloader_for({"u": "# nothing\n"}))
        self.assertEqual({}, lists)
        self.assertEqual({ns.MALWARE: "empty rule list"}, failures)


class UpdateTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="pvpn-netshield-")
        self.db = FakeDb({ns.KEY_ENABLED: "true"})

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_full_update_writes_rule_sets_and_marks_selection_applied(self):
        result = ns.update_lists(self.db, downloader_for(all_sources_ok()), self.dir)
        self.assertEqual({}, result["failures"])
        self.assertEqual(sorted(ns.DOWNLOADABLE_CATEGORIES), result["updated"])
        with open(ns.rule_set_path(ns.MALWARE, self.dir), encoding="utf-8") as handle:
            self.assertEqual({"version": 3, "rules": [{"domain_suffix": ["malware.example"]}]}, json.load(handle))
        self.assertEqual(ns.fingerprint(ns.empty_sources()), self.db.values[ns.KEY_FINGERPRINT])
        self.assertFalse(ns.needs_update(self.db, self.dir))
        self.assertEqual("5", self.db.values[ns.KEY_DOMAIN_COUNT])

    def test_partial_failure_keeps_previous_list_and_retries_later(self):
        ns.write_rule_set(ns.MALWARE, {"old-malware.example"}, self.dir)
        responses = all_sources_ok(**{ns.DEFAULT_URLS[ns.MALWARE]: ns.NetShieldError("HTTP 410")})

        result = ns.update_lists(self.db, downloader_for(responses), self.dir)

        self.assertEqual({ns.MALWARE: "HTTP 410"}, result["failures"])
        self.assertEqual({"old-malware.example"}, ns.load_domains(ns.MALWARE, self.dir))
        self.assertEqual({"ads.example", "shared.example"}, ns.load_domains(ns.ADS, self.dir))
        self.assertEqual({ns.MALWARE: "HTTP 410"}, ns.stored_failures(self.db))
        self.assertNotIn(ns.KEY_FINGERPRINT, self.db.values)
        self.assertTrue(ns.needs_update(self.db, self.dir))
        # The failed attempt was just made, so the automatic retry waits an hour.
        self.assertFalse(ns.update_due(self.db, self.dir))

    def test_update_fails_only_when_nothing_downloaded(self):
        responses = {url: ns.NetShieldError("HTTP 410") for url in ns.DEFAULT_URLS.values()}
        with self.assertRaisesRegex(ns.NetShieldError, "no filter list"):
            ns.update_lists(self.db, downloader_for(responses), self.dir)
        self.assertEqual(4, len(ns.stored_failures(self.db)))
        self.assertFalse(ns.update_state()["running"])
        self.assertEqual("no filter list could be updated", ns.update_state()["error"])

    def test_update_due_rules(self):
        self.assertTrue(ns.update_due(self.db, self.dir, now=10_000))
        self.db.values[ns.KEY_ENABLED] = "false"
        self.assertFalse(ns.update_due(self.db, self.dir, now=10_000))
        self.db.values[ns.KEY_ENABLED] = "true"
        ns.update_lists(self.db, downloader_for(all_sources_ok()), self.dir)
        updated = int(self.db.values[ns.KEY_UPDATED_AT])
        self.assertFalse(ns.update_due(self.db, self.dir, now=updated + 60))
        self.assertTrue(ns.update_due(self.db, self.dir, now=updated + ns.MAX_LIST_AGE_SECONDS + 4000))

    def test_level_change_needs_missing_lists(self):
        ns.write_rule_set(ns.MALWARE, {"m.example"}, self.dir)
        self.db.values.update({
            ns.KEY_SOURCE_VERSION: str(ns.SOURCE_VERSION),
            ns.KEY_FINGERPRINT: ns.fingerprint(ns.empty_sources()),
            ns.KEY_UPDATED_AT: "1000",
        })
        self.assertFalse(ns.needs_update(self.db, self.dir, now=1000))
        self.db.values[ns.KEY_LEVEL] = ns.LEVEL_ADS_TRACKERS
        self.assertTrue(ns.needs_update(self.db, self.dir, now=1000))


class RuleSetSectionTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="pvpn-netshield-")
        self.db = FakeDb({ns.KEY_ENABLED: "true", ns.KEY_LEVEL: ns.LEVEL_ADS_TRACKERS})

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_only_active_regular_files_are_listed(self):
        for category in (ns.MALWARE, ns.ADS, ns.ADULT, ns.CUSTOM):
            ns.write_rule_set(category, {f"{category}.example"}, self.dir)
        target = os.path.join(self.dir, "elsewhere.json")
        with open(target, "w", encoding="utf-8") as handle:
            handle.write("{}")
        os.symlink(target, ns.rule_set_path(ns.TRACKERS, self.dir))

        sets = ns.active_rule_sets(self.db, self.dir)

        self.assertEqual([ns.MALWARE, ns.ADS, ns.CUSTOM], [category for category, _ in sets])
        self.assertTrue(all(os.path.isabs(path) for _, path in sets))
        section = ns.engine_section(sets)
        self.assertTrue(section.startswith("\n[NetShield]\n"))
        self.assertIn(f"malware = {os.path.abspath(ns.rule_set_path(ns.MALWARE, self.dir))}\n", section)

    def test_disabled_or_empty_gives_no_section(self):
        ns.write_rule_set(ns.MALWARE, {"m.example"}, self.dir)
        self.db.values[ns.KEY_ENABLED] = "false"
        self.assertEqual([], ns.active_rule_sets(self.db, self.dir))
        self.assertEqual("", ns.engine_section([]))

    def test_rule_set_write_replaces_planted_symlink(self):
        target = os.path.join(self.dir, "victim.txt")
        with open(target, "w", encoding="utf-8") as handle:
            handle.write("keep")
        os.symlink(target, ns.rule_set_path(ns.MALWARE, self.dir))
        ns.write_rule_set(ns.MALWARE, {"m.example"}, self.dir)
        with open(target, encoding="utf-8") as handle:
            self.assertEqual("keep", handle.read())
        self.assertFalse(os.path.islink(ns.rule_set_path(ns.MALWARE, self.dir)))


class CustomListTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="pvpn-netshield-")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_merge_replace_and_clear(self):
        self.assertEqual(2, ns.import_custom("a.example\n0.0.0.0 b.example\n", directory=self.dir))
        self.assertEqual(3, ns.import_custom("||c.example^\n", directory=self.dir))
        self.assertEqual(1, ns.import_custom("d.example", replace=True, directory=self.dir))
        self.assertEqual({"d.example"}, ns.custom_domains(self.dir))
        ns.clear_custom(self.dir)
        self.assertEqual(set(), ns.custom_domains(self.dir))

    def test_rejects_empty_and_invalid_url(self):
        with self.assertRaisesRegex(ns.NetShieldError, "no valid domains"):
            ns.import_custom("# nothing here", directory=self.dir)
        with self.assertRaisesRegex(ns.NetShieldError, "invalid URL"):
            ns.import_custom_from_url("file:///etc/hosts", directory=self.dir)

    def test_import_from_url(self):
        count = ns.import_custom_from_url("https://lists.example.net/x", downloader=lambda url: "x.example\n",
                                          directory=self.dir)
        self.assertEqual(1, count)


class StatsTest(unittest.TestCase):
    def test_summary_matches_android_estimates(self):
        summary = ns.stats_summary({ns.MALWARE: 2, ns.ADS: 3, ns.TRACKERS: 5, ns.ADULT: 7})
        self.assertEqual({"malware_blocked": 2, "ads_blocked": 3, "trackers_blocked": 5,
                          "saved_bytes": 3 * 150_000 + 5 * 4_000}, summary)
        self.assertEqual(0, ns.stats_summary(None)["saved_bytes"])

    def test_engine_counts_over_ipc(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        received = []

        def serve():
            conn, _ = server.accept()
            with conn:
                received.append(conn.recv(64))
                conn.sendall(b'{"malware":1,"ads":4,"trackers":2,"adult":0,"custom":-1}\n')

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            with mock.patch.object(ns, "ENGINE_IPC_ADDRESS", server.getsockname()):
                counts = ns.engine_block_counts(timeout=2)
        finally:
            thread.join(2)
            server.close()
        self.assertEqual([b"STATS"], received)
        self.assertEqual({"malware": 1, "ads": 4, "trackers": 2, "adult": 0}, counts)

    def test_engine_not_running(self):
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        address = probe.getsockname()
        probe.close()
        with mock.patch.object(ns, "ENGINE_IPC_ADDRESS", address):
            self.assertIsNone(ns.engine_block_counts(timeout=0.5))


class ApiTest(unittest.TestCase):
    def setUp(self):
        self.config_dir = tempfile.mkdtemp(prefix="pvpn-netshield-api-")
        os.environ["PVPN_CONFIG_DIR"] = self.config_dir
        from pvpn_cli import api as api_module
        from pvpn_cli.database import Database
        self.api = api_module
        self.db = Database()
        self.client = api_module.app.test_client()
        patcher = mock.patch.object(api_module, "start_netshield_update", return_value=True)
        self.start_update = patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        os.environ.pop("PVPN_CONFIG_DIR", None)
        shutil.rmtree(self.config_dir, ignore_errors=True)

    def test_enable_validates_and_starts_download(self):
        response = self.client.post("/api/netshield", json={"enabled": True, "level": "bogus"})
        self.assertEqual(400, response.status_code)
        self.assertFalse(ns.is_enabled(self.db))

        response = self.client.post("/api/netshield", json={"enabled": True, "level": "ads_trackers"})
        self.assertEqual(200, response.status_code)
        payload = response.get_json()["netshield"]
        self.assertTrue(payload["enabled"])
        self.assertEqual("ads_trackers", payload["level"])
        self.start_update.assert_called_once()

    def test_sources_route(self):
        response = self.client.post("/api/netshield/sources", json={"category": "ADS", "preset_id": "adguard-dns"})
        self.assertEqual(200, response.status_code)
        self.assertEqual({"ADS": "adguard-dns"}, json.loads(self.db.get_setting(ns.KEY_SOURCES))["presets"])
        self.assertFalse(ns.is_enabled(self.db))
        self.start_update.assert_called_once()

        response = self.client.post("/api/netshield/sources", json={"category": "malware", "url": URLHAUS})
        self.assertEqual(400, response.status_code)
        self.assertIn("retired", response.get_json()["error"])

        response = self.client.post("/api/netshield/sources", json={"reset_all": True})
        self.assertEqual(ns.empty_sources(), ns.load_sources(self.db))

    def test_custom_routes(self):
        response = self.client.post("/api/netshield/custom", json={"content": "a.example\nb.example"})
        self.assertEqual(2, response.get_json()["count"])
        self.assertEqual(2, response.get_json()["netshield"]["lists"]["custom_domain_count"])
        response = self.client.post("/api/netshield/custom", json={"content": "nothing"})
        self.assertEqual(400, response.status_code)
        response = self.client.delete("/api/netshield/custom")
        self.assertEqual(0, response.get_json()["netshield"]["lists"]["custom_domain_count"])

    def test_status_has_no_stats_when_disconnected(self):
        self.db.set_setting(ns.KEY_ENABLED, "true")
        summary = self.api.netshield_status(self.db, "DISCONNECTED")
        self.assertEqual({"enabled": True, "level": "malware", "stats": None}, summary)


if __name__ == "__main__":
    unittest.main()
