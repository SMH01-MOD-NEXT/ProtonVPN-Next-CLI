import io
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr
from unittest import mock

from pvpn_cli import sentry


class PrivacyOptionsTest(unittest.TestCase):
    def test_sdk_2_uses_send_default_pii(self):
        supported = {"dsn": None, "send_default_pii": None}
        self.assertEqual(sentry.privacy_options(supported), {"send_default_pii": False})

    def test_sdk_2_drops_locals_and_bodies(self):
        supported = {"send_default_pii": None, "include_local_variables": True,
                     "max_request_body_size": "medium"}
        self.assertEqual(sentry.privacy_options(supported), {
            "send_default_pii": False,
            "include_local_variables": False,
            "max_request_body_size": "never",
        })

    def test_sdk_3_uses_data_collection(self):
        # sentry-sdk 3.x has no send_default_pii and rejects it with TypeError.
        supported = {"dsn": None, "data_collection": {}}
        options = sentry.privacy_options(supported)
        self.assertNotIn("send_default_pii", options)
        self.assertEqual(options["data_collection"], sentry.PRIVATE_DATA_COLLECTION)

    def test_data_collection_is_a_copy(self):
        options = sentry.privacy_options({"data_collection": {}})
        options["data_collection"]["user_info"] = True
        options["data_collection"]["cookies"]["mode"] = "denylist"
        self.assertFalse(sentry.PRIVATE_DATA_COLLECTION["user_info"])
        self.assertEqual(sentry.PRIVATE_DATA_COLLECTION["cookies"], {"mode": "off"})

    def test_automatic_collection_is_off(self):
        collection = sentry.PRIVATE_DATA_COLLECTION
        self.assertFalse(collection["user_info"])
        self.assertFalse(collection["stack_frame_variables"])
        self.assertEqual(collection["http_bodies"], [])
        self.assertEqual(collection["cookies"], {"mode": "off"})
        self.assertEqual(collection["http_headers"], {"request": {"mode": "off"}})
        self.assertEqual(collection["url_query_params"], {"mode": "off"})

    def test_unknown_sdk_gets_no_privacy_option(self):
        self.assertEqual(sentry.privacy_options({"dsn": None}), {})
        self.assertEqual(sentry.privacy_options(None), {})


class InitSentryTest(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.dict(os.environ, {}, clear=False)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop("PVPN_DISABLE_SENTRY", None)

    def test_rejected_option_does_not_crash_startup(self):
        error = TypeError("Unknown option 'send_default_pii'")
        stderr = io.StringIO()
        with mock.patch.object(sentry.sentry_sdk, "init", side_effect=error), redirect_stderr(stderr):
            self.assertFalse(sentry.init_sentry())
        self.assertIn("Crash reporting disabled", stderr.getvalue())

    def test_only_supported_privacy_option_is_passed(self):
        with mock.patch.object(sentry, "_supported_options", return_value={"data_collection": {}}), \
                mock.patch.object(sentry.sentry_sdk, "init") as init:
            self.assertTrue(sentry.init_sentry())
        kwargs = init.call_args.kwargs
        self.assertNotIn("send_default_pii", kwargs)
        self.assertEqual(kwargs["data_collection"], sentry.PRIVATE_DATA_COLLECTION)
        self.assertIs(kwargs["before_send"], sentry.before_send)

    def test_missing_sdk_is_skipped(self):
        with mock.patch.object(sentry, "sentry_sdk", None):
            self.assertFalse(sentry.init_sentry())

    def test_env_switch_disables_reporting(self):
        os.environ["PVPN_DISABLE_SENTRY"] = "1"
        with mock.patch.object(sentry.sentry_sdk, "init") as init:
            self.assertFalse(sentry.init_sentry())
        init.assert_not_called()

    def test_release_comes_from_desktop_app(self):
        os.environ["PVPN_SENTRY_RELEASE"] = "pvpn-next-desktop@1.1.0"
        with mock.patch.object(sentry.sentry_sdk, "init") as init:
            self.assertTrue(sentry.init_sentry())
        self.assertEqual(init.call_args.kwargs["release"], "pvpn-next-desktop@1.1.0")

    def test_release_falls_back_for_standalone_cli(self):
        os.environ.pop("PVPN_SENTRY_RELEASE", None)
        with mock.patch.object(sentry.sentry_sdk, "init") as init:
            self.assertTrue(sentry.init_sentry())
        self.assertEqual(init.call_args.kwargs["release"], "1.0.0")


class CaptureExceptionTest(unittest.TestCase):
    def test_missing_sdk_is_a_no_op(self):
        with mock.patch.object(sentry, "sentry_sdk", None):
            self.assertIsNone(sentry.capture_exception(ValueError("boom")))

    def test_sdk_failure_is_swallowed(self):
        with mock.patch.object(sentry.sentry_sdk, "capture_exception", side_effect=RuntimeError("transport")):
            self.assertIsNone(sentry.capture_exception(ValueError("boom")))

    def test_forwards_to_sdk(self):
        error = ValueError("boom")
        with mock.patch.object(sentry.sentry_sdk, "capture_exception", return_value="event-id") as capture:
            self.assertEqual(sentry.capture_exception(error), "event-id")
        capture.assert_called_once_with(error)


class ConsentTestCase(unittest.TestCase):
    """Base for tests that change the Error Reporting toggles."""

    def setUp(self):
        saved = dict(sentry._consent)
        self.addCleanup(sentry._consent.update, saved)

    def consent(self, **stored):
        values = {key: "true" if value else "false" for key, value in stored.items()}
        sentry.load_consent(lambda key, default: values.get(key, default))


def error_event(handled):
    return {"exception": {"values": [{"type": "ValueError", "value": "boom",
                                      "mechanism": {"type": "generic", "handled": handled}}]}}


class ConsentTest(ConsentTestCase):
    def test_defaults_match_android(self):
        self.consent()
        self.assertEqual(sentry._consent, sentry.CONSENT_DEFAULTS)
        enabled = {key for key, value in sentry.CONSENT_DEFAULTS.items() if value}
        self.assertEqual(enabled, {"crash_reports_enabled", "sentry_non_fatal_enabled"})

    def test_unreadable_settings_turn_everything_off(self):
        self.consent(analytics_enabled=True)

        def broken(key, default):
            raise OSError("database is locked")

        with self.assertRaises(OSError):
            sentry.load_consent(broken)
        self.assertFalse(any(sentry._consent.values()))

    def test_crash_and_non_fatal_have_separate_switches(self):
        self.consent(crash_reports_enabled=False)
        self.assertIsNone(sentry.before_send(error_event(handled=False), {}))
        self.assertIsNotNone(sentry.before_send(error_event(handled=True), {}))
        self.consent(sentry_non_fatal_enabled=False)
        self.assertIsNotNone(sentry.before_send(error_event(handled=False), {}))
        self.assertIsNone(sentry.before_send(error_event(handled=True), {}))

    def test_breadcrumbs_need_analytics(self):
        crumb = {"message": "GET /api/events?token=abcd1234"}
        self.consent()
        self.assertIsNone(sentry.before_breadcrumb(dict(crumb), {}))
        event = sentry.before_send(dict(error_event(True), breadcrumbs={"values": [dict(crumb)]}), {})
        self.assertNotIn("breadcrumbs", event)
        self.consent(analytics_enabled=True)
        self.assertEqual(sentry.before_breadcrumb(dict(crumb), {})["message"],
                         "GET /api/events?token=[REDACTED]")

    def test_tracing_follows_performance_switch(self):
        self.consent()
        self.assertEqual(sentry.traces_sampler({"parent_sampled": True}), 0.0)
        self.assertIsNone(sentry.before_send_transaction({"transaction": "/api/status"}, {}))
        self.consent(sentry_performance_enabled=True)
        self.assertEqual(sentry.traces_sampler({}), 1.0)

    def test_only_own_log_lines_are_sent(self):
        self.consent(sentry_logs_enabled=True)
        own = {"body": "login failed for a@b.com", "attributes": {sentry.LOG_MARKER: True}}
        self.assertEqual(sentry.before_send_log(own, {})["body"], "login failed for [EMAIL]")
        self.assertIsNone(sentry.before_send_log({"body": "GET /api", "attributes": {}}, {}))
        self.consent()
        self.assertIsNone(sentry.before_send_log(dict(own), {}))

    def test_routine_log_lines_also_need_analytics(self):
        self.consent(sentry_logs_enabled=True)
        with mock.patch.object(sentry, "sentry_logger") as logger:
            sentry.record_log("info", "done")
            sentry.record_log("error", "failed")
        logger.info.assert_not_called()
        logger.error.assert_called_once()

    def test_metrics_need_analytics_and_metrics(self):
        for analytics, metrics, expected in ((True, False, 0), (False, True, 0), (True, True, 1)):
            self.consent(analytics_enabled=analytics, sentry_metrics_enabled=metrics)
            with mock.patch.object(sentry, "sentry_metrics") as sdk:
                sentry.record_count("login_success")
            self.assertEqual(sdk.count.call_count, expected)

    def test_outcome_names_match_android(self):
        self.consent(analytics_enabled=True, sentry_metrics_enabled=True)
        with mock.patch.object(sentry, "sentry_metrics") as sdk:
            sentry.record_outcome("login", started_at=0.0)
            sentry.record_outcome("vpn_connection", error="x", failure="failure")
        self.assertEqual(sdk.distribution.call_args.args[0], "login_latency")
        self.assertEqual([call.args[0] for call in sdk.count.call_args_list],
                         ["login_success", "vpn_connection_failure"])


class ScrubTest(unittest.TestCase):
    def test_free_text(self):
        text = "user a@b.com from 10.1.2.3 via https://example.com/x Bearer abc.def"
        self.assertEqual(sentry.scrub_text(text),
                         "user [EMAIL] from [IPv4] via [URL_REDACTED] [AUTH_REDACTED]")
        self.assertEqual(sentry.scrub_text("peer 2001:db8::1 at 12:30:45"), "peer [IPv6] at 12:30:45")

    def test_vpn_config_is_dropped_whole(self):
        config = "[Interface]\nPrivateKey = x\nAddress = y\n[Peer]\n"
        self.assertEqual(sentry.scrub_text(config), "[VPN_CONFIG_REDACTED]")

    def test_structured_data(self):
        self.assertEqual(
            sentry.scrub_value({"Password": "p", "code": "1", "wg_private_key": "k", "Code": 1000,
                                "nested": [{"AccessToken": "t", "note": "ok"}]}),
            {"Password": "[REDACTED]", "code": "[REDACTED]", "wg_private_key": "[REDACTED]",
             "Code": "[REDACTED]", "nested": [{"AccessToken": "[REDACTED]", "note": "ok"}]})


class SettingsAppliesConsentTest(ConsentTestCase):
    def test_posted_toggle_applies_at_once(self):
        from pvpn_cli import api

        config_dir = tempfile.mkdtemp(prefix="pvpn-consent-")
        self.addCleanup(shutil.rmtree, config_dir, ignore_errors=True)
        with mock.patch.dict(os.environ, {"PVPN_CONFIG_DIR": config_dir}):
            client = api.app.test_client()
            response = client.post("/api/settings", json={"sentry_logs_enabled": "true",
                                                          "crash_reports_enabled": "false"})
            stored = client.get("/api/settings").json["settings"]
        self.assertEqual(response.status_code, 200)
        self.assertTrue(sentry._consent["sentry_logs_enabled"])
        self.assertFalse(sentry._consent["crash_reports_enabled"])
        self.assertEqual(stored["sentry_non_fatal_enabled"], "true")
        self.assertEqual(stored["analytics_enabled"], "false")


if __name__ == "__main__":
    unittest.main()
