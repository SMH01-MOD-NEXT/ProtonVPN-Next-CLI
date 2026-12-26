"""Tests for the ByeDPI bypass: flag parsing and validation, the process and the tester.

The process tests use the engine/ciadpi built by scripts/byedpi.sh and are skipped
without it. Nothing leaves the loopback interface.
"""
import http.server
import os
import socket
import subprocess
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

os.environ.setdefault("PVPN_DISABLE_SENTRY", "1")

from pvpn_cli import api_bypass, byedpi, byedpi_tester
from pvpn_cli.byedpi_strategies import FAST_STRATEGIES, LISTED_STRATEGIES, SITES


class FakeDb:
    def __init__(self, values=None):
        self.values = dict(values or {})

    def get_setting(self, key, default=None):
        return self.values.get(key, default)

    def set_setting(self, key, value):
        self.values[key] = value


def byedpi_db(**values):
    return FakeDb(dict({api_bypass.KEY_ENABLED: "true", api_bypass.KEY_STRATEGY: "byedpi"},
                       **values))


class ShellSplitTest(unittest.TestCase):
    def test_matches_android(self):
        cases = {
            "": [],
            "  -s1\t -d1\n": ["-s1", "-d1"],
            '-l:"a b" -n x': ["-l:a b", "-n", "x"],
            "-n 'a b'": ["-n", "a b"],
            '-l:"\\xe3\\x00" -a1': ["-l:\\xe3\\x00", "-a1"],
            '"a\\"b"': ['a"b'],
            "a\\ b": ["a\\", "b"],
            '-e "" -s1': ["-e", "", "-s1"],
            '""': [""],
            '"open': ["open"],
            "a\xa0b": ["a\xa0b"],  # Java does not treat a no-break space as whitespace.
        }
        for text, tokens in cases.items():
            self.assertEqual(tokens, byedpi.shell_split(text), repr(text))


class ValidationTest(unittest.TestCase):
    def test_every_bundled_strategy_is_accepted(self):
        for strategy in FAST_STRATEGIES + LISTED_STRATEGIES:
            tokens = byedpi.build_args(strategy, byedpi.DEFAULT_SNI)
            self.assertTrue(tokens, strategy)
            self.assertNotIn("{sni}", " ".join(tokens))

    def test_listener_files_and_daemon_options_are_refused(self):
        for flags in (
            "-i 0.0.0.0", "-i0.0.0.0", "--ip=0.0.0.0", "--ip 0.0.0.0", "--i 0.0.0.0",
            "-p 1", "--port=1", "--po 1", "-D", "--daemon", "-w /tmp/x", "-E",
            "-y /tmp/cache", "--cache-file=-", "-P /tmp/sock", "-s1 -Ni0.0.0.0",
            "-l /etc/passwd", "-l/etc/passwd", "--fake-data=/etc/passwd", "--fake-d x",
            "-H /etc/passwd", "--hosts hosts.txt", "-j /etc/passwd", "--ipset=list",
            "--", "-s1 -- -i 0.0.0.0", "--nope", "--dis 1", "--md5sig=1", "-k", "-:",
            # A value must not be readable as an option when ciadpi parses again.
            "-n -i", "--comment -p", "-s", "-s1\0",
        ):
            with self.assertRaises(byedpi.ByeDpiError, msg=flags):
                byedpi.build_args(flags, "google.com")

    def test_md5sig_is_refused_and_not_tested_without_linux(self):
        with mock.patch.object(byedpi, "MD5SIG_AVAILABLE", False):
            with self.assertRaisesRegex(byedpi.ByeDpiError, "only works on Linux"):
                byedpi.build_args("-d1 -S", "google.com")
            for mode in byedpi_tester.MODES:
                strategies = byedpi_tester.strategies_for(mode)
                self.assertTrue(strategies)
                self.assertFalse([s for s in strategies if "-S" in byedpi.shell_split(s)])

    def test_ordinary_values_are_accepted(self):
        for flags in ("--fake -1 --ttl 8", "-f-200", "-l:abc -H:example.com -j:10.0.0.0/8",
                      "-C 127.0.0.1:1080", "--split 1+s --disorder=3+s -a1", "stray"):
            byedpi.build_args(flags, "google.com")

    def test_sni_cannot_add_options(self):
        with self.assertRaises(byedpi.ByeDpiError):
            byedpi.build_args("-n {sni}", "a.example -p 80")

    def test_stored_values_and_defaults(self):
        db = FakeDb()
        self.assertEqual({"flags": "-s1 -d1", "sni": "google.com"}, byedpi.get_settings(db))
        byedpi.set_settings(db, flags="")
        self.assertEqual({"flags": "", "sni": "google.com"}, byedpi.get_settings(db))
        for kwargs in ({"flags": 1}, {"sni": "a" * 254}, {"flags": "a" * 4097}):
            with self.assertRaises(byedpi.ByeDpiError):
                byedpi.set_settings(db, **kwargs)
        db.set_setting(byedpi.KEY_FLAGS, "-i 0.0.0.0")
        self.assertIn("-i", byedpi.settings_error(db))


class AvailabilityTest(unittest.TestCase):
    def test_missing_binary(self):
        db = byedpi_db()
        with mock.patch.object(byedpi, "is_available", return_value=False):
            self.assertEqual(api_bypass.STRATEGY_PROTON_MIRRORS, api_bypass.effective_strategy(db))
            with self.assertRaises(api_bypass.BypassError) as raised:
                api_bypass.set_strategy("byedpi", db)
            self.assertEqual("byedpi_unavailable", raised.exception.code)


@unittest.skipUnless(byedpi.is_available(), "engine/ciadpi is not built")
class ProcessTest(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(api_bypass, "any_vpn_active", return_value=False)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(byedpi.stop)

    def serve(self, body=b"x" * 40000, declared=None, status=200):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(status)
                self.send_header("Content-Length", str(len(body) if declared is None else declared))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{server.server_address[1]}/"

    def test_listens_on_loopback_and_is_reused_until_the_flags_change(self):
        db = byedpi_db()
        port = byedpi.ensure_running(db)
        self.assertIsNotNone(port)
        self.assertEqual(port, byedpi.ensure_running(db))
        process = byedpi._running["process"]
        self.assertEqual(["--ip", "127.0.0.1", "--port", str(port), "-s1", "-d1"], process.args[1:])
        db.set_setting(byedpi.KEY_FLAGS, "-s2")
        self.assertIsNotNone(byedpi.ensure_running(db))
        self.assertIsNotNone(process.poll())

    def test_unsafe_or_broken_flags_do_not_start(self):
        for flags in ("-i 0.0.0.0", "-s bogus"):
            self.assertIsNone(byedpi.ensure_running(byedpi_db(byedpi_flags=flags)), flags)
            self.assertIsNone(byedpi._running)

    def test_stops_when_another_strategy_is_chosen(self):
        db = byedpi_db()
        byedpi.ensure_running(db)
        process = byedpi._running["process"]
        api_bypass.sync_byedpi(db)
        self.assertIsNone(process.poll())
        db.set_setting(api_bypass.KEY_STRATEGY, "cloudflare")
        api_bypass.sync_byedpi(db)
        self.assertIsNotNone(process.poll())

    def test_request_goes_through_the_proxy(self):
        url = self.serve(b"hello")
        opener = urllib.request.build_opener(*api_bypass.byedpi_handlers(byedpi_db()))
        with opener.open(url, timeout=5) as response:
            self.assertEqual(b"hello", response.read())
        self.assertIsNotNone(byedpi._running)

    def test_urlopen_uses_the_proxy_and_goes_direct_only_when_it_is_gone(self):
        url = self.serve(b"hello")
        route = {"kind": "byedpi", "url": url, "host": "vpn-api.proton.me"}
        db = byedpi_db()
        with mock.patch.object(api_bypass, "resolve_route", return_value=route):
            with api_bypass.urlopen(url, timeout=5, db=db) as response:
                self.assertEqual(b"hello", response.read())
            process = byedpi._running["process"]
            port = byedpi._running["port"]
            process.kill()
            process.wait()
            # Looks alive to ensure_running, then refuses: the direct retry must answer.
            with mock.patch.object(byedpi, "ensure_running", return_value=port):
                with api_bypass.urlopen(url, timeout=5, db=db) as response:
                    self.assertEqual(b"hello", response.read())

    def test_names_are_resolved_before_the_proxy(self):
        seen = []

        def connect(host, port, destination, *args):
            seen.append(destination)
            raise OSError("stop here")

        answers = [(socket.AF_INET6, 1, 6, "", ("::1", 443, 0, 0)),
                   (socket.AF_INET, 1, 6, "", ("192.0.2.1", 443))]
        with mock.patch.object(api_bypass, "socks5_connect", connect), \
                mock.patch.object(socket, "getaddrinfo", return_value=answers):
            with self.assertRaises(OSError):
                api_bypass._socks_open(byedpi.proxy_settings(1), "api.example", 443, 5, None)
            with self.assertRaises(OSError):
                api_bypass._socks_open({"host": "p", "port": 1}, "api.example", 443, 5, None)
        self.assertEqual(["192.0.2.1", "::1", "api.example"], seen)

    def test_site_check_needs_the_whole_body(self):
        started = byedpi.start_process([])
        self.assertIsNotNone(started)
        process, port = started
        self.addCleanup(byedpi.stop_process, process)
        self.assertTrue(byedpi_tester.check_site(self.serve(), port))
        self.assertFalse(byedpi_tester.check_site(self.serve(declared=50000), port))
        self.assertFalse(byedpi_tester.check_site(self.serve(status=403), port))

    def test_nothing_survives_the_parent(self):
        if not sys.platform.startswith("linux"):
            self.skipTest("parent-death signal is Linux only")
        script = ("import os, signal\n"
                  "from pvpn_cli import byedpi\n"
                  "process, port = byedpi.start_process([])\n"
                  "print(process.pid, flush=True)\n"
                  "os.kill(os.getpid(), signal.SIGKILL)\n")
        output = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True,
                                timeout=20, cwd=os.path.dirname(os.path.abspath(__file__))).stdout
        status = f"/proc/{int(output)}/status"
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            try:
                with open(status) as handle:
                    if "State:\tZ" in handle.read():
                        return
            except OSError:
                return
            time.sleep(0.05)
        self.fail("ciadpi outlived its parent")


class TesterTest(unittest.TestCase):
    def run_test(self, scores, mode="fast"):
        db = FakeDb({byedpi.KEY_SNI: "example.org"})
        applied = []
        tester = byedpi_tester.StrategyTester()
        with mock.patch.object(tester, "_try", side_effect=scores), \
                mock.patch.object(byedpi, "is_available", return_value=True):
            self.assertTrue(tester.start(db, mode, on_applied=lambda: applied.append(True)))
            tester._thread.join(5)
        return db, tester.state(), applied

    def test_modes(self):
        fast = byedpi_tester.strategies_for("fast")
        self.assertEqual(list(FAST_STRATEGIES), fast)
        medium = byedpi_tester.strategies_for("medium")
        full = byedpi_tester.strategies_for("full")
        self.assertEqual(len(dict.fromkeys(FAST_STRATEGIES + LISTED_STRATEGIES[:10])), len(medium))
        self.assertEqual(len(dict.fromkeys(FAST_STRATEGIES + LISTED_STRATEGIES)), len(full))

    def test_first_perfect_strategy_is_applied(self):
        db, state, applied = self.run_test([2, len(SITES), 0])
        expected = FAST_STRATEGIES[1].replace("{sni}", "example.org")
        self.assertEqual(expected, db.get_setting(byedpi.KEY_FLAGS))
        self.assertEqual("byedpi", api_bypass.get_strategy(db))
        self.assertTrue(api_bypass.is_enabled(db))
        self.assertIsNone(db.get_setting(api_bypass.KEY_PROXY_HOST))
        self.assertEqual([True], applied)
        self.assertEqual([len(SITES), 2], [r["success"] for r in state["results"]])
        self.assertEqual((False, 1.0, 2), (state["running"], state["progress"], state["step"]))

    def test_imperfect_results_change_nothing(self):
        db, state, applied = self.run_test([1, 3, 1, 3])
        self.assertIsNone(db.get_setting(byedpi.KEY_FLAGS))
        self.assertFalse(applied)
        self.assertEqual([3, 3, 1, 1], [r["success"] for r in state["results"]])

    def test_stop_drops_the_unfinished_strategy(self):
        tester = byedpi_tester.StrategyTester()
        entered = threading.Event()

        def slow(strategy, sni, cancel):
            entered.set()
            cancel.wait(5)
            return len(SITES)

        db = FakeDb()
        with mock.patch.object(tester, "_try", side_effect=slow):
            tester.start(db, "fast")
            self.assertTrue(entered.wait(5))
            self.assertFalse(tester.start(db, "fast"))
            tester.stop()
        state = tester.state()
        self.assertEqual((False, []), (state["running"], state["results"]))
        self.assertEqual({}, db.values)

    def test_unknown_mode(self):
        with self.assertRaises(ValueError):
            byedpi_tester.StrategyTester().start(FakeDb(), "all")


if __name__ == "__main__":
    unittest.main()
