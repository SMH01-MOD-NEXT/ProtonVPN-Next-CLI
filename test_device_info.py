"""Tests for the spoofed Android device profiles."""
import unittest
import uuid
from unittest import mock

from pvpn_cli.auth import ProtonAuthApi
from pvpn_cli.cli.commands import auth as auth_commands
from pvpn_cli.device_info import DeviceInfoProvider

VERSION = "5.22.38.0"


def challenge_of(provider):
    return provider.build_challenge_payload()["Payload"]["vpn-android-v4-challenge-0"]


class MainProfileTest(unittest.TestCase):
    def setUp(self):
        self.provider = DeviceInfoProvider()

    def test_user_agent(self):
        self.assertEqual(
            self.provider.get_spoofed_user_agent(),
            f"ProtonVPN/{VERSION} (Android 17; Samsung SM-S921U)",
        )

    def test_login_requests_send_the_android_identity(self):
        """A project rename once changed the User-Agent the Proton API receives."""
        with mock.patch("pvpn_cli.auth.Database"):
            headers = ProtonAuthApi().headers
        self.assertTrue(headers["User-Agent"].startswith(f"ProtonVPN/{VERSION} "))
        self.assertEqual(headers["x-pm-appversion"], f"android-vpn@{VERSION}-dev+play")

    def test_challenge_payload(self):
        challenge = challenge_of(self.provider)
        self.assertEqual(challenge["v"], VERSION)
        self.assertEqual(challenge["timezone"], "America/New_York")
        self.assertEqual(challenge["timezoneOffset"], 300)
        self.assertEqual(challenge["storageCapacity"], 256.0)
        self.assertEqual(challenge["keyboards"], ["com.samsung.android.honeyboard"])

    def test_device_hash_is_stable_and_bound_to_the_model(self):
        with mock.patch.object(uuid, "getnode", return_value=123456789):
            first = DeviceInfoProvider().device_hash
            second = DeviceInfoProvider().device_hash
        self.assertEqual(first, second)
        self.assertEqual(
            first, self.provider._java_string_hashcode("123456789:SM-S921U")
        )
        self.assertNotEqual(
            first, self.provider._java_string_hashcode("123456789")
        )


class EmulatorProfileTest(unittest.TestCase):
    """The CAPTCHA trigger relies on its own device data, not on the main profile."""

    def test_trigger_captcha_keeps_the_emulator_profile(self):
        with mock.patch.object(auth_commands, "ProtonAuthApi") as api_class, \
                mock.patch("builtins.print"):
            api = api_class.return_value
            api.headers = {}
            auth_commands.do_trigger_captcha()

        api.login_guest.assert_called_once_with()
        self.assertEqual(
            api.headers["User-Agent"],
            f"ProtonVPN/{VERSION} (Android 16; Google sdk_gphone64_x86_64)",
        )
        self.assertEqual(
            challenge_of(api.device_info),
            {
                "type": "me.proton.core.challenge.data.frame.ChallengeFrame.Device",
                "v": VERSION,
                "appLang": "en",
                "timezone": "Europe/Volgograd",
                "deviceName": -1631082355,
                "regionCode": "US",
                "timezoneOffset": -180,
                "isJailbreak": False,
                "isEmulator": True,
                "preferredContentSize": "1.0",
                "storageCapacity": 5.800384521484375,
                "isDarkmodeOn": False,
                "keyboards": [
                    "com.google.android.inputmethod.latin",
                    "com.google.android.tts",
                ],
            },
        )


if __name__ == "__main__":
    unittest.main()
