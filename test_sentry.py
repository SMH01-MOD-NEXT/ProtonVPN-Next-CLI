import io
import os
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


if __name__ == "__main__":
    unittest.main()
