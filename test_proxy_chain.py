import base64
import json
import os
import socket
import unittest
from unittest import mock

from pvpn_cli import proxy_chain

UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
REALITY_KEY = "Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw"
VLESS = f"vless://{UUID}@x.example.com:443?type=xhttp&path=%2Fxh&security=reality&pbk={REALITY_KEY}&sni=www.apple.com&sid=ab#XHTTP"
VMESS = f"vmess://{UUID}@203.0.113.9:443?type=ws&path=%2Fws&security=tls&sni=v.example.com#WS"
ENGINE = os.environ.get("PVPN_TEST_ENGINE", "/tmp/pvpn-engine-test")


class FakeDb:
    def __init__(self):
        self.settings = {}

    def get_setting(self, key, default=None):
        return self.settings.get(key, default)

    def set_setting(self, key, value):
        self.settings[key] = value


def fake_inspect(text, engine_path):
    servers = {VLESS: ("x.example.com", "XHTTP"), VMESS: ("203.0.113.9", "WS")}
    if text not in servers:
        return {"hops": [], "error": "unsupported proxy link"}
    server, name = servers[text]
    return {"hops": [{"name": name, "server": server, "port": 443}]}


def fake_resolver(host, *args):
    table = {
        "x.example.com": [(socket.AF_INET6, 1, 6, "", ("2001:db8::7", 0)), (socket.AF_INET, 1, 6, "", ("198.51.100.7", 0))],
    }
    if host not in table:
        raise socket.gaierror("no such host")
    return table[host]


class SettingsTest(unittest.TestCase):
    def test_save_and_load(self):
        db = FakeDb()
        proxy_chain.save(db, hops=[VLESS + "  \n", " ", VMESS], enabled=True)
        self.assertTrue(proxy_chain.is_enabled(db))
        self.assertEqual(proxy_chain.load_hops(db), [VLESS, VMESS])
        self.assertEqual(proxy_chain.state(db)["max_hops"], 4)

    def test_rejects_duplicates_and_long_chains(self):
        db = FakeDb()
        with self.assertRaises(proxy_chain.ProxyChainError):
            proxy_chain.save(db, hops=[VLESS, VLESS + "\n"])
        with self.assertRaises(proxy_chain.ProxyChainError):
            proxy_chain.save(db, hops=[f"{VMESS}{i}" for i in range(5)])
        with self.assertRaises(proxy_chain.ProxyChainError):
            proxy_chain.save(db, hops="not a list")
        self.assertEqual(proxy_chain.load_hops(db), [])

    def test_bad_stored_value(self):
        db = FakeDb()
        db.settings[proxy_chain.KEY_HOPS] = "{broken"
        self.assertEqual(proxy_chain.load_hops(db), [])


class PrepareTest(unittest.TestCase):
    def test_section_and_direct_address(self):
        with mock.patch.object(proxy_chain, "inspect", fake_inspect):
            section, direct, hops = proxy_chain.prepare([VMESS, VLESS], "engine", fake_resolver)
        # The last hop is dialled directly; IPv4 wins so routes stay simple.
        self.assertEqual(direct, "198.51.100.7")
        self.assertEqual([hop["name"] for hop in hops], ["WS", "XHTTP"])
        lines = section.strip().splitlines()
        self.assertEqual(lines[0], "[ProxyChain]")
        self.assertEqual(base64.b64decode(lines[1].split(" = ", 1)[1]).decode(), VMESS)
        self.assertEqual(base64.b64decode(lines[2].split(" = ", 1)[1]).decode(), VLESS)
        self.assertIn("Override = x.example.com=198.51.100.7", lines)
        self.assertFalse(any("203.0.113.9=" in line for line in lines))

    def test_errors_name_the_hop(self):
        with mock.patch.object(proxy_chain, "inspect", fake_inspect):
            with self.assertRaisesRegex(proxy_chain.ProxyChainError, "Proxy 2: unsupported"):
                proxy_chain.prepare([VMESS, "trojan://x@a:1"], "engine", fake_resolver)
            with self.assertRaisesRegex(proxy_chain.ProxyChainError, "no proxies"):
                proxy_chain.prepare([], "engine", fake_resolver)

    def test_unresolvable_host(self):
        def inspect(text, engine_path):
            return {"hops": [{"name": "n", "server": "nowhere.invalid", "port": 1}]}
        with mock.patch.object(proxy_chain, "inspect", inspect):
            with self.assertRaisesRegex(proxy_chain.ProxyChainError, "Cannot resolve"):
                proxy_chain.prepare([VMESS], "engine", fake_resolver)

    def test_one_proxy_per_hop(self):
        def inspect(text, engine_path):
            return {"hops": [{"server": "1.1.1.1"}, {"server": "1.0.0.1"}]}
        with mock.patch.object(proxy_chain, "inspect", inspect):
            self.assertIn("found 2", proxy_chain.inspect_hop("x", "engine")["error"])

    def test_inspect_reports_a_dead_engine(self):
        with self.assertRaises(proxy_chain.ProxyChainError):
            proxy_chain.inspect(VLESS, "/nonexistent/pvpn-engine")


@unittest.skipUnless(os.access(ENGINE, os.X_OK), "engine binary not built")
class EngineTest(unittest.TestCase):
    def test_engine_parses_links(self):
        payload = proxy_chain.inspect_hop(VLESS, ENGINE)
        self.assertNotIn("error", payload)
        hop = payload["hops"][0]
        self.assertEqual((hop["name"], hop["protocol"], hop["server"], hop["port"], hop["core"]),
                         ("XHTTP", "vless", "x.example.com", 443, "xray"))
        self.assertIn("not supported", json.dumps(proxy_chain.inspect("trojan://x@a.com:1", ENGINE)).lower())


if __name__ == "__main__":
    unittest.main()
