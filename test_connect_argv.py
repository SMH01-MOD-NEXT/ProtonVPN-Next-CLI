"""Server IDs that start with '-' must reach connect as the server argument."""
import os
import sys
import unittest
from unittest import mock

from pvpn_cli import api
from pvpn_cli.cli import app as cli_app
from pvpn_cli.cli.argv import protect_server_id_argv

# A real logical server ID returned as the fastest free server.
DASH_ID = "-5sAC4HrCUFzmgJZ9yqWTkwsooc-h1_5_UIQShX7kDKMSL6X2sGpEdZ6EUvM_e1QuC4AQFxtwRbxtED52mSUeQ=="


class ProtectServerIdArgvTest(unittest.TestCase):
    def test_moves_connect_options_before_the_separator(self):
        self.assertEqual(
            protect_server_id_argv(["--config-dir=/c", "--gui-mode", "connect", DASH_ID,
                                    "awg=vpn-next-default", "--port=0"]),
            ["--config-dir=/c", "--gui-mode", "connect", "--port=0", "--", DASH_ID,
             "awg=vpn-next-default"])

    def test_handles_option_values_in_the_next_token(self):
        self.assertEqual(
            protect_server_id_argv(["--config-dir", "connect", "connect", "--port", "51820", DASH_ID]),
            ["--config-dir", "connect", "connect", "--port", "51820", "--", DASH_ID])

    def test_protects_the_custom_default_server(self):
        self.assertEqual(
            protect_server_id_argv(["set-default-connect", "custom", DASH_ID]),
            ["set-default-connect", "--", "custom", DASH_ID])

    def test_leaves_other_commands_and_existing_separators_alone(self):
        for argv in (["--gui-mode", "disconnect"], ["connect", "--", DASH_ID], ["status"], []):
            self.assertEqual(protect_server_id_argv(argv), argv)

    def test_help_still_works(self):
        self.assertEqual(protect_server_id_argv(["connect", "-h"]), ["connect", "-h", "--"])


class RunCliServerIdTest(unittest.TestCase):
    def run_cli(self, argv):
        with mock.patch.dict(os.environ), \
                mock.patch.object(cli_app, "fix_config_permissions"), \
                mock.patch.object(cli_app, "ensure_daemon_running"), \
                mock.patch.object(cli_app, "do_connect") as do_connect, \
                mock.patch.object(cli_app, "do_set_default_connect") as do_default:
            cli_app.run_cli(argv)
        return do_connect, do_default

    def test_dash_server_id_reaches_connect(self):
        do_connect, _ = self.run_cli(["--gui-mode", "connect", DASH_ID, "awg=vpn-next-default", "--port=0"])
        do_connect.assert_called_once_with(DASH_ID, "vpn-next-default", 0)

    def test_plain_server_name_still_works(self):
        do_connect, _ = self.run_cli(["connect", "NL-FREE#2"])
        do_connect.assert_called_once_with("NL-FREE#2", None, None)

    def test_dash_server_id_reaches_default_connect(self):
        _, do_default = self.run_cli(["set-default-connect", "custom", DASH_ID])
        do_default.assert_called_once()
        self.assertIn(DASH_ID, do_default.call_args.args)


class WindowsCliExitCodeTest(unittest.TestCase):
    def run_elevated(self, returncode, out, err):
        proc = mock.Mock(returncode=returncode)
        proc.communicate.return_value = (out, err)
        # An absolute, existing argv[0] keeps shutil.which (Windows-only code
        # under a patched platform) out of the way.
        with mock.patch.object(sys, "argv", [sys.executable]), \
                mock.patch("pvpn_cli.routing.get_config_dir", return_value="/tmp/pvpn-test"), \
                mock.patch.object(sys, "platform", "win32"), \
                mock.patch("subprocess.Popen", return_value=proc):
            return api.run_cli_elevated(["connect", DASH_ID])

    def test_usage_error_reaches_the_gui(self):
        err = (b"usage: pvpn-next-windows.exe connect [-h] [--port PORT] server [awg]\r\n"
               b"pvpn-next-windows.exe connect: error: the following arguments are required: server\r\n")
        with self.assertRaises(RuntimeError) as ctx:
            self.run_elevated(2, b"", err)
        self.assertIn("the following arguments are required: server", str(ctx.exception))

    def test_cli_error_line_wins(self):
        with self.assertRaises(RuntimeError) as ctx:
            self.run_elevated(1, b"-> Starting\r\n[ERROR] Engine binary not found\r\n", b"")
        self.assertEqual(str(ctx.exception), "Engine binary not found")

    def test_success_returns_the_output(self):
        self.assertEqual(self.run_elevated(0, b"-> Handshake confirmed.\r\n", b""), "-> Handshake confirmed.")


if __name__ == "__main__":
    unittest.main()
