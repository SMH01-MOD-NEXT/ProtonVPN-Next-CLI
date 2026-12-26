"""The AI assistant: providers, HTTP client, proposal parsing and action planning."""

import json
import os
import shutil
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

os.environ["PVPN_DISABLE_SENTRY"] = "1"

from pvpn_cli import api as api_module
from pvpn_cli import backup, proxy_chain
from pvpn_cli.ai import actions, assistant, client, providers
from pvpn_cli.database import Database
from pvpn_cli.profiles import ProfileService
from pvpn_cli.split import model as split_model
from pvpn_cli.vpn import ProtonVpnApi

def _server(server_id, name, country, city, tier, load, entry=None):
    return {"ID": server_id, "Name": name, "EntryCountry": entry or country, "ExitCountry": country,
            "City": city, "Tier": tier, "Load": load}


SERVERS = [
    _server("nl-free", "NL-FREE#1", "NL", "Amsterdam", 0, 40),
    _server("nl-plus", "NL#2", "NL", "Amsterdam", 2, 5),
    _server("us-free", "US-FREE#1", "US", "New York", 0, 20),
]


class AiTestCase(unittest.TestCase):
    def setUp(self):
        self.config_dir = tempfile.mkdtemp(prefix="pvpn-ai-")
        os.environ["PVPN_CONFIG_DIR"] = self.config_dir
        self.db = Database()

    def tearDown(self):
        os.environ.pop("PVPN_CONFIG_DIR", None)
        shutil.rmtree(self.config_dir, ignore_errors=True)

    def add_servers(self):
        self.db.save_servers(SERVERS)

    def log_in(self):
        self.db.save_session("access", "refresh", "uid", "user")


class ProviderTest(AiTestCase):
    def test_openai_and_its_first_model_are_the_default(self):
        provider = providers.selected(self.db)
        self.assertEqual("openai", provider["id"])
        self.assertEqual(provider["models"][0], providers.selected_model(self.db, provider))

    def test_custom_provider_is_stored_in_the_android_shape_and_selected(self):
        saved = providers.save_custom(self.db, None, "My AI", "https://llm.example.com/v1", "anthropic")
        self.assertEqual("custom:my-ai", saved["id"])
        self.assertEqual("custom:my-ai", providers.selected(self.db)["id"])
        stored = json.loads(self.db.get_setting(providers.KEY_CUSTOM))
        self.assertEqual({"id", "name", "baseUrl", "format", "models"}, set(stored[0]))
        second = providers.save_custom(self.db, None, "My AI", "https://other.example.com", "gemini")
        self.assertEqual("custom:my-ai-2", second["id"])
        self.assertEqual("openai", second["format"])  # Gemini cannot be a custom format.

    def test_editing_keeps_the_id_and_deleting_the_selection_returns_to_openai(self):
        saved = providers.save_custom(self.db, None, "Local", "http://127.0.0.1:8080", "openai")
        providers.cache_models(self.db, saved["id"], ["m1", "m1", " m2 "])
        edited = providers.save_custom(self.db, saved["id"], "Renamed", "http://127.0.0.1:9", "openai")
        self.assertEqual(saved["id"], edited["id"])
        self.assertEqual(["m1", "m2"], edited["models"])
        providers.delete_custom(self.db, saved["id"])
        self.assertEqual([], providers.custom_providers(self.db))
        self.assertEqual("openai", providers.selected(self.db)["id"])
        self.assertEqual("gpt-5.6-sol", self.db.get_setting(providers.KEY_MODEL))

    def test_invalid_form_fields_are_refused(self):
        for name, url, code in (("", "https://a.example.com", "name"), ("x", "https://localhost", "url"),
                                ("x", "ftp://a.example.com", "url"), ("x", "https://a.example.com/ b", "url"),
                                ("x", "https://a.example.com:port", "url")):
            with self.assertRaises(providers.ProviderError) as caught:
                providers.save_custom(self.db, None, name, url, "openai")
            self.assertEqual(code, caught.exception.code, url)

    def test_endpoints_accept_a_root_or_a_full_path(self):
        def url(base, fmt):
            return providers.chat_url({"base_url": base, "format": fmt}, "m")

        self.assertEqual("https://a.io/v1/chat/completions", url("https://a.io/v1/", "openai"))
        self.assertEqual("https://a.io/v1/chat/completions", url("https://a.io/v1/chat/completions", "openai"))
        self.assertEqual("https://a.io/v1/messages", url("https://a.io/v1/chat/completions", "anthropic"))
        self.assertEqual("https://a.io/v1beta/models/m:generateContent", url("https://a.io/v1beta", "gemini"))
        self.assertEqual("https://a.io/v1/models",
                         providers.models_url({"base_url": "https://a.io/v1/messages"}))

    def test_model_list_of_each_format(self):
        self.assertEqual(["a", "b"], providers.parse_model_list(
            "openai", {"data": [{"id": "b"}, {"id": "a"}, {"id": "a"}]}))
        self.assertEqual(["g"], providers.parse_model_list("gemini", {"models": [{"name": "models/g"}]}))
        self.assertEqual([], providers.parse_model_list("openai", []))


class _Handler(BaseHTTPRequestHandler):
    requests = []
    reply = (200, {}, b"{}")

    def _serve(self):
        length = int(self.headers.get("Content-Length") or 0)
        type(self).requests.append((self.command, self.path, dict(self.headers), self.rfile.read(length)))
        status, headers, body = type(self).reply
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = _serve

    def log_message(self, *args):
        pass


class ClientTest(AiTestCase):
    def serve(self, status=200, payload=None, headers=None):
        handler = type("Handler", (_Handler,), {"requests": [], "reply": (
            status, headers or {}, json.dumps(payload or {}).encode())})
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return handler, f"http://127.0.0.1:{server.server_address[1]}/v1"

    def provider(self, url, fmt):
        return {"id": "custom:x", "base_url": url, "format": fmt, "models": []}

    def test_each_format_sends_its_key_in_a_header_and_reads_its_answer(self):
        cases = (
            ("openai", {"choices": [{"message": {"content": "ok"}}]}, "Authorization", "Bearer secret"),
            ("anthropic", {"content": [{"text": "ok"}]}, "X-api-key", "secret"),
            ("gemini", {"candidates": [{"content": {"parts": [{"text": "ok"}]}}]},
             "X-goog-api-key", "secret"),
        )
        for fmt, payload, header, value in cases:
            handler, url = self.serve(payload=payload)
            answer = client.query(self.db, self.provider(url, fmt), "m", "secret", "sys", "q", False)
            self.assertEqual("ok", answer)
            method, path, headers, body = handler.requests[0]
            self.assertEqual(value, {k.lower(): v for k, v in headers.items()}[header.lower()])
            self.assertNotIn("secret", path)
            self.assertNotIn(b"secret", body)

    def test_a_redirect_does_not_receive_the_key(self):
        target, target_url = self.serve(payload={"data": [{"id": "m"}]})
        _, url = self.serve(302, headers={"Location": target_url + "/models"})
        for fmt in ("openai", "anthropic", "gemini"):
            target.requests.clear()
            client.list_models(self.db, self.provider(url, fmt if fmt != "gemini" else "openai"),
                               "secret", False)
            self.assertNotIn("secret", json.dumps(target.requests[0][2]))

    def test_errors_carry_no_key_url_or_body(self):
        _, url = self.serve(401, {"error": "bad key secret"})
        with self.assertRaises(client.AiRequestError) as caught:
            client.query(self.db, self.provider(url, "openai"), "m", "secret", "sys", "q", False)
        self.assertEqual("HTTP 401", str(caught.exception))
        with self.assertRaises(client.AiRequestError) as caught:
            client.query(self.db, self.provider(url, "openai"), "m", "se\ncret", "sys", "q", False)
        self.assertNotIn("cret", str(caught.exception))

    def test_custom_proxy_is_used_only_when_it_is_the_strategy_and_complete(self):
        handlers = client.api_bypass.custom_proxy_handlers
        self.db.set_setting(client.api_bypass.KEY_PROXY_HOST, "127.0.0.1")
        self.assertEqual([], handlers(self.db))
        client.api_bypass.set_strategy("custom_proxy", self.db)
        self.assertTrue(handlers(self.db))
        self.db.set_setting(client.api_bypass.KEY_PROXY_HOST, " ")
        self.assertEqual([], handlers(self.db))

    def test_bypass_uses_the_custom_proxy_only_when_asked(self):
        _, url = self.serve(payload={"data": [{"id": "m"}]})
        with mock.patch.object(client.api_bypass, "custom_proxy_handlers", return_value=[]) as handlers:
            client.list_models(self.db, self.provider(url, "openai"), "k", False)
            handlers.assert_not_called()
            client.list_models(self.db, self.provider(url, "openai"), "k", True)
            handlers.assert_called_once()


class ProposalTest(AiTestCase):
    def test_fenced_answer_with_a_profile(self):
        proposal = assistant.parse_proposal(
            '```json\n{"title":"T","summary":"S","actions":[{"action":"create_profile","name":"Work",'
            '"port":"443","obfuscationEnabled":true,"serverId":null}]}\n```')
        self.assertEqual(("T", "S"), (proposal["title"], proposal["summary"]))
        preview = proposal["actions"][0]["profile"]
        self.assertEqual(("Work", 443, True, None),
                         (preview["name"], preview["port"], preview["obfuscationEnabled"], preview["serverId"]))

    def test_array_and_bare_action_leave_the_texts_to_the_gui(self):
        for raw in ('[{"action":"disconnect"}]', '{"action":"disconnect"}'):
            proposal = assistant.parse_proposal(raw)
            self.assertIsNone(proposal["title"])
            self.assertIsNone(proposal["summary"])
            self.assertTrue(proposal["actions"][0]["destructive"])

    def test_unusable_answers(self):
        too_many = json.dumps([{"action": "disconnect"}] * (assistant.MAX_ACTIONS + 1))
        for raw in ("", "nonsense", "3", "[]", '{"actions":[1]}', '{"actions":[{"action":5}]}', too_many):
            with self.assertRaises(assistant.AssistantError, msg=raw[:40]):
                assistant.parse_proposal(raw)

    def test_request_refinement_and_context(self):
        self.db.set_setting("ai_enabled", "true")
        self.db.set_setting(providers.KEY_API_KEY, "key")
        self.add_servers()
        current = assistant.parse_proposal('{"title":"T","actions":[{"action":"disconnect"}]}')
        with mock.patch.object(assistant.client, "query", return_value='[{"action":"disconnect"}]') as query, \
                mock.patch.object(assistant, "_running_applications", return_value=["firefox"]):
            assistant.propose(self.db, "again", current)
        system, user = query.call_args.args[4], query.call_args.args[5]
        self.assertIn("NL(2, avgLoad=", system)
        self.assertIn("Running applications:\nfirefox", system)
        self.assertNotIn("key", user)
        self.assertIn('"actions": [{"action": "disconnect"}]', user)
        self.assertTrue(query.call_args.args[6])  # Bypass is on by default.

    def test_request_needs_the_switch_and_a_key(self):
        with self.assertRaises(assistant.AssistantError) as caught:
            assistant.propose(self.db, "q")
        self.assertEqual("disabled", caught.exception.code)
        self.db.set_setting("ai_enabled", "true")
        with self.assertRaises(assistant.AssistantError) as caught:
            assistant.propose(self.db, "q")
        self.assertEqual("no_api_key", caught.exception.code)


class PlanTest(AiTestCase):
    """Runs the planned requests against the real API where no network or tunnel is involved."""

    def setUp(self):
        super().setUp()
        self.web = api_module.app.test_client()
        patcher = mock.patch.object(api_module, "start_netshield_update", return_value=False)
        patcher.start()
        self.addCleanup(patcher.stop)

    def plan(self, action, **options):
        return actions.plan_action(self.db, action, **options)

    def apply(self, action, **options):
        plan = self.plan(action, **options)
        for step in plan["steps"]:
            response = self.web.open(step["path"], method=step["method"], json=step["body"])
            self.assertTrue(response.get_json()["success"], (step, response.get_json()))
        return plan

    def setting(self, key, value):
        return self.apply({"action": "set_setting", "key": key, "value": value})

    def assert_refused(self, code, action):
        with self.assertRaises(assistant.AssistantError) as caught:
            self.plan(action)
        self.assertEqual(code, caught.exception.code, action)

    def test_settings_are_saved_through_the_settings_api(self):
        expected = (
            ("auto_connect", True, "auto_connect", "true"),
            ("notifications", "false", "notifications_enabled", "false"),
            ("allow_lan", 1, "allow_lan", "true"),
            ("vpn_port", "443", "vpn_port", "443"),
            ("custom_dns", "9.9.9.9", "custom_dns", "9.9.9.9"),
            ("server_load_display", "PERCENT", "server_load_display_mode", "percent"),
            ("ip_rotation_interval", 30, "ip_rotation_interval_minutes", "30"),
            ("spoof_country_code", "de", "spoof_country_code", "DE"),
            ("traffic_stats", False, "traffic_stats_enabled", "false"),
            ("connection_verification_mode", "BALANCED", "connection_verification_mode", "balanced"),
            ("connection_verification_mode", "RELAXED", "connection_verification_mode", "handshake"),
            ("connection_auto_reconnect", False, "connection_auto_reconnect", "false"),
            ("handshake_timeout", 12, "handshake_timeout_seconds", "12"),
        )
        for key, value, stored_key, stored in expected:
            self.setting(key, value)
            self.assertEqual(stored, self.db.get_setting(stored_key), key)

    def test_netshield_bypass_split_and_proxy_chain(self):
        self.setting("netshield", "ADS_TRACKERS")
        self.assertEqual("ads_trackers", self.db.get_setting("netshield_level"))
        self.setting("netshield", "disabled")
        self.assertEqual("false", self.db.get_setting("netshield_enabled"))
        self.setting("api_bypass_enabled", False)
        self.setting("api_bypass_strategy", "cloudflare")
        self.assertFalse(api_module.api_bypass.is_enabled(self.db))
        self.apply({"action": "set_split_tunneling", "enabled": True, "mode": "include"})
        self.apply({"action": "add_split_tunneling_app", "packageName": "firefox"})
        self.apply({"action": "add_split_tunneling_app", "packageName": "firefox"})
        config = split_model.load_config()
        self.assertEqual(("include", ["firefox"]), (config["mode"], [i["value"] for i in config["items"]]))
        self.apply({"action": "remove_split_tunneling_app", "packageName": "firefox"})
        self.assertEqual([], split_model.load_config()["items"])
        self.db.set_setting("obfuscation_enabled", "true")
        self.setting("proxy_chain_enabled", True)
        self.assertEqual("false", self.db.get_setting("obfuscation_enabled"))
        self.setting("obfuscation_enabled", True)
        self.assertFalse(proxy_chain.is_enabled(self.db))
        self.setting("proxy_chain_enabled", True)
        self.apply({"action": "set_obfuscation", "enabled": True})
        self.assertFalse(proxy_chain.is_enabled(self.db))
        self.assertEqual("true", self.db.get_setting("obfuscation_enabled"))
        self.setting("obfuscation_advanced", True)
        self.assertEqual("true", self.db.get_setting("obfuscation_advanced_mode"))
        self.apply({"action": "set_obfuscation", "enabled": True, "advanced": False})
        self.assertEqual("false", self.db.get_setting("obfuscation_advanced_mode"))

    def test_values_that_cannot_be_applied(self):
        def setting(key, value):
            return {"action": "set_setting", "key": key, "value": value}

        for key in ("tor_mode", "unsupported", "ai_api_key"):
            self.assert_refused("unsupported_setting", setting(key, True))
        for action in (setting("kill_switch", None), {"action": "set_kill_switch"},
                       setting("vpn_port", 70000), setting("ip_rotation_interval", 7),
                       setting("handshake_timeout", "soon"), setting("split_tunneling_mode", "both"),
                       {"action": "set_certificate_type", "type": "forever"}):
            self.assert_refused("invalid_value", action)
        self.assert_refused("unknown_theme", setting("theme", "pink"))
        self.assert_refused("unknown_netshield", setting("netshield", "max"))
        self.assert_refused("unknown_action", {"action": "reset_settings"})

    def test_theme_is_left_to_the_gui(self):
        plan = self.plan({"action": "set_setting", "key": "theme", "value": "GOLD_DARK"})
        self.assertEqual([{"client": "theme", "value": "GoldDark"}], plan["steps"])

    def test_profiles(self):
        self.add_servers()
        self.apply({"action": "create_profile", "name": "Home", "city": "amsterdam", "port": 0},
                   profile_name="Fallback")
        self.apply({"action": "create_profile", "serverName": "us-free#1", "serverId": None},
                   profile_name="Fallback")
        created = {p["name"]: p for p in ProfileService(self.db).list_profiles()}
        self.assertEqual(("city", "NL"), (created["Home"]["target_type"], created["Home"]["country"]))
        self.assertFalse(created["Home"]["obfuscation_enabled"])
        self.assertEqual(("server", "us-free"),
                         (created["Fallback"]["target_type"], created["Fallback"]["server_id"]))

        self.apply({"action": "update_profile", "profileName": "home", "port": 443, "city": None,
                    "country": "USA"})
        home = ProfileService(self.db).get_profile(created["Home"]["id"])
        self.assertEqual(("country", "US", 443, "Home"),
                         (home["target_type"], home["country"], home["port"], home["name"]))

        self.apply({"action": "update_profile", "profileId": home["id"], "obfuscationEnabled": True,
                    "obfuscationProfileId": "missing"})
        self.assertEqual("vpn-next-default",
                         ProfileService(self.db).get_profile(home["id"])["awg_config"])

        self.apply({"action": "delete_profile", "profileId": home["id"]})
        self.assertIsNone(ProfileService(self.db).get_profile(home["id"]))
        self.assert_refused("profile_not_found", {"action": "delete_profile", "profileName": "Home"})

    def test_awg_changes_never_edit_a_built_in_configuration(self):
        before = self.db.get_awg_config("vpn-next-default")["params"]
        plan = self.apply({"action": "set_awg_params", "jc": 7, "rekeyTimeout": "5"},
                          awg_config_name="Assistant")
        self.assertEqual([], plan["warnings"])
        self.assertEqual("5", backup.stored_params(self.db.get_awg_config("Assistant")["params"])["rekeytimeout"])
        self.assertEqual(before, self.db.get_awg_config("vpn-next-default")["params"])
        self.assertEqual("Assistant", self.db.get_setting("obfuscation_config"))
        self.assertEqual(7, backup.stored_params(self.db.get_awg_config("Assistant")["params"])["jc"])

        # The selected custom configuration is edited in place.
        self.apply({"action": "set_obfuscation", "enabled": True, "params": {"jmax": 9}},
                   awg_config_name="Assistant")
        params = backup.stored_params(self.db.get_awg_config("Assistant")["params"])
        self.assertEqual((7, 9), (params["jc"], params["jmax"]))
        self.assertIsNone(self.db.get_awg_config("Assistant 2"))
        self.assertEqual("config", self.db.get_setting("active_awg_mode"))

        # A name that is taken is never overwritten.
        self.apply({"action": "set_obfuscation", "enabled": True, "profileId": "preset-high",
                    "params": {"jc": 2}}, awg_config_name="Assistant")
        self.assertEqual("Assistant 2", self.db.get_setting("obfuscation_config"))
        self.assert_refused("invalid_value", {"action": "set_awg_params", "i2": "a, b"})
        self.assert_refused("obfuscation_profile_not_found",
                            {"action": "set_obfuscation", "enabled": True, "profileId": "missing"})

    def test_connect_picks_the_server_like_android(self):
        self.assert_refused("server_list_empty", {"action": "connect"})
        self.add_servers()
        self.assert_refused("no_session", {"action": "connect"})
        self.log_in()
        with mock.patch.object(ProtonVpnApi, "get_max_tier", return_value=0):
            for action, server in (({}, "us-free"), ({"country": "Netherlands"}, "nl-free"),
                                   ({"city": "new york"}, "us-free"), ({"serverName": "nl#2"}, "nl-plus"),
                                   ({"serverName": None, "country": "US"}, "us-free")):
                step = self.plan({"action": "connect", **action})["steps"][0]
                self.assertEqual({"server": server}, step["body"], action)
            self.assert_refused("location_not_found", {"action": "connect", "country": "JP"})
            # Secure Core: the country is where the traffic leaves, not where it enters.
            self.db.save_servers(SERVERS + [_server("sc", "CH-JP#1", "JP", "Tokyo", 0, 1, entry="CH")])
            self.assertEqual({"server": "sc"},
                             self.plan({"action": "connect", "country": "Japan"})["steps"][0]["body"])
            self.assert_refused("location_not_found", {"action": "connect", "country": "CH"})

    def test_certificate_and_server_actions_need_a_session(self):
        for kind in ("refresh_servers", "refresh_certificate", "refresh_session"):
            self.assert_refused("no_session", {"action": kind})
        self.log_in()
        plan = self.plan({"action": "set_certificate_type", "type": "extended"})
        self.assertEqual(["/api/settings", "/api/cert/register"], [s["path"] for s in plan["steps"]])
        steps = self.plan({"action": "refresh_servers"}, locale="ru_RU")["steps"]
        self.assertEqual(["/api/servers/fetch", "/api/servers/loads"], [s["path"] for s in steps])
        self.assertEqual({"locale": "ru_RU"}, steps[0]["body"])


class RouteTest(AiTestCase):
    def setUp(self):
        super().setUp()
        self.web = api_module.app.test_client()

    def test_the_stored_key_is_only_returned_behind_the_api_token(self):
        body = self.web.post("/api/ai/config", json={"api_key": " secret "}).get_json()
        self.assertEqual(("", True), (body["config"]["api_key"], body["config"]["api_key_set"]))
        self.assertNotIn("secret", self.web.get("/api/settings").get_data(as_text=True))
        with mock.patch.object(api_module, "global_api_token", "t"):
            self.assertEqual(401, self.web.get("/api/ai/config").status_code)
            body = self.web.get("/api/ai/config", headers={"Authorization": "Bearer t"}).get_json()
        self.assertEqual("secret", body["config"]["api_key"])

    def test_without_a_token_a_new_destination_forgets_the_key(self):
        def post(path, **data):
            return self.web.post(path, json=data).get_json()["config"]

        self.assertTrue(post("/api/ai/config", api_key="secret")["api_key_set"])
        self.assertTrue(post("/api/ai/config", model="m", bypass_blocks=True)["api_key_set"])
        added = post("/api/ai/providers", name="Other", base_url="https://o.example.com", format="openai")
        self.assertFalse(added["api_key_set"])
        self.assertTrue(post("/api/ai/config", provider_id="openai", api_key="new")["api_key_set"])
        with mock.patch.object(api_module, "global_api_token", "t"):
            kept = self.web.post("/api/ai/config", json={"provider_id": "anthropic"},
                                 headers={"Authorization": "Bearer t"}).get_json()["config"]
        self.assertTrue(kept["api_key_set"])

    def test_configuration_and_errors(self):
        body = self.web.post("/api/ai/config", json={"provider_id": "gemini", "bypass_blocks": False}).get_json()
        self.assertEqual(("gemini", "gemini-3.6-flash", False),
                         (body["config"]["provider_id"], body["config"]["model"], body["config"]["bypass_blocks"]))
        response = self.web.post("/api/ai/providers", json={"name": "x", "base_url": "nope", "format": "openai"})
        self.assertEqual((400, "provider_url"), (response.status_code, response.get_json()["code"]))
        self.assertEqual("no_api_key", self.web.post("/api/ai/models").get_json()["code"])
        self.assertEqual("disabled", self.web.post("/api/ai/proposal", json={"query": "q"}).get_json()["code"])
        response = self.web.post("/api/ai/plan", json={"action": {"action": "nope"}}).get_json()
        self.assertEqual(("unknown_action", {"action": "nope"}), (response["code"], response["params"]))
        body = self.web.post("/api/ai/plan", json={"action": {"action": "disconnect"}}).get_json()
        self.assertEqual("/api/vpn/disconnect", body["steps"][0]["path"])


if __name__ == "__main__":
    unittest.main()
