import json
import unittest

from pvpn_cli import api_bypass, ip_lookup


class FakeDb:
    def __init__(self, values=None):
        self.values = dict(values or {})

    def get_setting(self, key, default=None):
        return self.values.get(key, default)

    def set_setting(self, key, value):
        self.values[key] = value


PROTON_URL = "https://api.protonvpn.ch/vpn/v1/location"
MYIP_URL = "https://api.myip.com"
FREEIPAPI_URL = "https://free.freeipapi.com/api/v1/json"


def responder(answers):
    """fetch() stub: answers maps URL -> body (dict) or an exception; unknown URLs fail."""
    calls = []

    def fetch(url, timeout):
        calls.append(url)
        answer = answers.get(url)
        if answer is None:
            raise OSError("unreachable")
        if isinstance(answer, list):
            answer = answer.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return json.dumps(answer).encode()

    return fetch, calls


class CatalogueTest(unittest.TestCase):
    def test_default_catalogue_order_and_defaults(self):
        db = FakeDb()
        ids = [service["id"] for service in ip_lookup.catalogue(db)]
        self.assertEqual(ids, ["proton", "cloudflare", "deno", "api.myip.com", "freeipapi"])
        self.assertEqual(ip_lookup.ordered_enabled(db), ["proton", "api.myip.com", "freeipapi"])

    def test_event_entries_sit_between_mirrors_and_public_services(self):
        events = [
            {"id": "a", "name": "Spring", "url": "https://spring.example.net/api", "enabled": True},
            # Same host as a built-in mirror: already offered as Cloudflare.
            {"id": "b", "name": "Dup", "url": "https://home.smh01.net.eu.org/x", "enabled": True},
            {"id": "c", "name": "Off", "url": "https://off.example.net/", "enabled": False},
        ]
        db = FakeDb({api_bypass.KEY_EVENTS: json.dumps(events)})
        services = ip_lookup.catalogue(db)
        kinds = [service["kind"] for service in services]
        self.assertEqual(kinds, ["proton", "built_in", "built_in", "event", "public", "public"])
        event = services[3]
        self.assertEqual(event["name"], "Spring")
        self.assertTrue(event["id"].startswith("event:"))
        self.assertEqual(event["urls"][0], "https://spring.example.net/__proxy/whoami")
        # Off by default: a new endpoint needs an explicit choice.
        self.assertNotIn(event["id"], ip_lookup.enabled_ids(db))

    def test_legacy_single_event_is_listed(self):
        db = FakeDb({api_bypass.KEY_EVENT_URL: "https://legacy.example.org/api/",
                     api_bypass.KEY_EVENT_NAME: "Legacy"})
        names = [s["name"] for s in ip_lookup.catalogue(db) if s["kind"] == "event"]
        self.assertEqual(names, ["Legacy"])

    def test_echo_urls_follow_routing(self):
        self.assertEqual(ip_lookup.echo_urls("https://a.example/api/"),
                         ["https://a.example/__proxy/whoami", "https://a.example/api?__path=/__proxy/whoami"])
        self.assertEqual(ip_lookup.echo_urls("https://x.vercel.app/")[0],
                         "https://x.vercel.app/api?__path=/__proxy/whoami")

    def test_current_enabled_maps_retired_ids(self):
        services = ip_lookup.catalogue(FakeDb())
        self.assertEqual(ip_lookup.current_enabled({"cloudflare-site", "event", "vercel", "gone"}, services),
                         {"cloudflare"})

    def test_corrupt_selection_falls_back_to_defaults(self):
        self.assertEqual(ip_lookup.stored_ids(FakeDb({ip_lookup.KEY_SERVICES: "{oops"})),
                         set(ip_lookup.DEFAULT_ENABLED_IDS))


class SelectionTest(unittest.TestCase):
    def test_set_enabled_persists_and_ignores_unknown(self):
        db = FakeDb()
        ip_lookup.set_enabled(db, ["deno", "nope"], True)
        self.assertEqual(ip_lookup.enabled_ids(db), {"proton", "api.myip.com", "freeipapi", "deno"})

    def test_disabling_the_last_service_forgets_the_real_address(self):
        db = FakeDb()
        self.assertTrue(ip_lookup.set_cached_real_location(db, "203.0.113.7", "de"))
        self.assertEqual(ip_lookup.cached_real_location(db), ("203.0.113.7", "DE"))
        ip_lookup.set_enabled(db, ["proton", "api.myip.com", "freeipapi"], False)
        self.assertEqual(ip_lookup.enabled_ids(db), set())
        self.assertIsNone(ip_lookup.cached_real_location(db))
        # An answer still in flight must not bring it back.
        self.assertFalse(ip_lookup.set_cached_real_location(db, "203.0.113.7", "DE"))
        self.assertIsNone(ip_lookup.cached_real_location(db))

    def test_cache_write_only_when_changed(self):
        db = FakeDb()
        self.assertTrue(ip_lookup.set_cached_real_location(db, "203.0.113.7", "DE"))
        self.assertFalse(ip_lookup.set_cached_real_location(db, "203.0.113.7", "DE"))


class ParsingTest(unittest.TestCase):
    def test_read_location_shapes(self):
        self.assertEqual(ip_lookup.read_location({"IP": "198.51.100.1", "Country": "NL"}), ("198.51.100.1", "NL"))
        self.assertEqual(ip_lookup.read_location({"ip": "198.51.100.2", "country": "Netherlands", "cc": "NL"}),
                         ("198.51.100.2", "NL"))
        self.assertEqual(ip_lookup.read_location({"ipAddress": "2001:db8::1", "countryCode": "DE"}),
                         ("2001:db8::1", "DE"))
        self.assertEqual(ip_lookup.read_location({"query": "198.51.100.3", "country_code": "XX"}),
                         ("198.51.100.3", ""))
        self.assertIsNone(ip_lookup.read_location({"ip": "<html>"}))
        self.assertIsNone(ip_lookup.read_location(b"not json"))

    def test_normalise_address(self):
        self.assertEqual(ip_lookup.normalise_address("[2001:db8::1]:443"), "2001:db8::1")
        self.assertEqual(ip_lookup.normalise_address("198.51.100.4:5555"), "198.51.100.4")
        self.assertEqual(ip_lookup.normalise_address("::ffff:198.51.100.5"), "198.51.100.5")

    def test_sanitise(self):
        self.assertIsNone(ip_lookup.sanitise("abc"))
        self.assertIsNone(ip_lookup.sanitise(""))
        self.assertEqual(ip_lookup.sanitise("198.51.100.6", "T1"), ("198.51.100.6", ""))

    def test_should_refresh_real(self):
        self.assertTrue(ip_lookup.should_refresh_real(False, True))
        self.assertTrue(ip_lookup.should_refresh_real(True, False))
        self.assertFalse(ip_lookup.should_refresh_real(True, True))


class FetchTest(unittest.TestCase):
    def test_nothing_is_requested_without_services(self):
        db = FakeDb({ip_lookup.KEY_SERVICES: "[]"})
        fetch, calls = responder({})
        self.assertIsNone(ip_lookup.fetch_location(db, fetch=fetch, sleep=lambda _: None))
        self.assertEqual(calls, [])

    def test_only_enabled_services_in_catalogue_order(self):
        db = FakeDb()
        fetch, calls = responder({FREEIPAPI_URL: {"ipAddress": "198.51.100.9", "countryCode": "NL"}})
        self.assertEqual(ip_lookup.fetch_location(db, fetch=fetch, sleep=lambda _: None), ("198.51.100.9", "NL"))
        self.assertEqual(calls, [PROTON_URL, MYIP_URL, FREEIPAPI_URL])

    def test_own_sources_get_a_second_attempt_and_a_country_probe(self):
        db = FakeDb({ip_lookup.KEY_SERVICES: json.dumps(["deno", "cloudflare"])})
        deno_direct = "https://protonvpn-next-web--main.smh01-mirrors.deno.net/__proxy/whoami"
        site_direct = "https://home.smh01.net.eu.org/__proxy/whoami"
        fetch, calls = responder({
            deno_direct: [OSError("cold"), {"ip": "198.51.100.10"}],
            site_direct: {"ip": "198.51.100.10", "country": "NL"},
        })
        found = ip_lookup.fetch_location(db, russian=True, fetch=fetch, sleep=lambda _: None)
        self.assertEqual(found, ("198.51.100.10", "NL"))
        # Russian ranking asks Deno first; its missing country comes from Cloudflare.
        self.assertEqual(calls[:3], [deno_direct, deno_direct, site_direct])

    def test_vpn_lookup_retries_a_leaked_answer(self):
        db = FakeDb({ip_lookup.KEY_SERVICES: json.dumps(["proton"])})
        fetch, calls = responder({PROTON_URL: [
            {"IP": "203.0.113.7", "Country": "DE"},
            {"IP": "185.177.124.191"},
        ]})
        ip, country = ip_lookup.fetch_vpn_location(db, "203.0.113.7", "nl", fetch=fetch, sleep=lambda _: None)
        self.assertEqual((ip, country), ("185.177.124.191", "NL"))
        self.assertEqual(len(calls), 2)

    def test_vpn_lookup_reports_unknown_instead_of_the_real_address(self):
        db = FakeDb({ip_lookup.KEY_SERVICES: json.dumps(["proton"])})
        fetch, calls = responder({PROTON_URL: [{"IP": "203.0.113.7"}] * 3})
        self.assertEqual(ip_lookup.fetch_vpn_location(db, "203.0.113.7", "NL", fetch=fetch, sleep=lambda _: None),
                         (None, None))
        self.assertEqual(len(calls), ip_lookup.VPN_LOOKUP_CYCLES)

    def test_vpn_lookup_stops_when_the_tunnel_goes_down(self):
        db = FakeDb()
        fetch, calls = responder({})
        self.assertEqual(ip_lookup.fetch_vpn_location(db, None, "NL", fetch=fetch, still_connected=lambda: False,
                                                      sleep=lambda _: None), (None, None))
        self.assertEqual(calls, [])

    def test_state_hides_urls(self):
        state = ip_lookup.state(FakeDb())
        self.assertEqual(state["enabled"], ["proton", "api.myip.com", "freeipapi"])
        self.assertNotIn("urls", state["services"][0])


if __name__ == "__main__":
    unittest.main()
