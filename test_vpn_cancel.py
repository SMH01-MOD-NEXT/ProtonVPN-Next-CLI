"""GUI connect/disconnect: exit codes, error text and Disconnect-as-cancel."""
import sys
import threading
import unittest
from unittest import mock

from pvpn_cli import api
from pvpn_cli.cli import app as cli_app


class CliExitCodeTest(unittest.TestCase):
    def test_failed_command_keeps_its_exit_code(self):
        argv = ["pvpn-next", "--gui-mode", "connect", "X"]
        with mock.patch.object(sys, "argv", argv), \
                mock.patch.object(cli_app, "run_cli", side_effect=SystemExit(1)):
            with self.assertRaises(SystemExit) as ctx:
                cli_app.main()
        self.assertEqual(ctx.exception.code, 1)


class CliErrorMessageTest(unittest.TestCase):
    def test_prefers_the_cli_error_line(self):
        out = ("-> Saved AWG configuration to /x/connection.conf\n"
               "[ERROR] Engine binary not found at /x/pvpn-engine. Ensure it is compiled.\n")
        self.assertEqual(api.cli_error_message(out, "", 1),
                         "Engine binary not found at /x/pvpn-engine. Ensure it is compiled.")

    def test_falls_back_to_last_stderr_line(self):
        self.assertEqual(api.cli_error_message("", "noise\nboom\n", 3), "boom")
        self.assertEqual(api.cli_error_message("", "", 3), "VPN command failed with exit code 3")


class DisconnectDuringConnectTest(unittest.TestCase):
    def setUp(self):
        self.client = api.app.test_client()
        api.connect_cancel.clear()

    def test_disconnect_cancels_and_waits_for_running_connect(self):
        api.connection_operation_lock.acquire()
        cancelled = threading.Event()

        def running_connect():
            # Stand-in for a connect: holds the lock until asked to stop.
            if api.connect_cancel.wait(5):
                cancelled.set()
            api.connection_operation_lock.release()

        worker = threading.Thread(target=running_connect)
        worker.start()
        with mock.patch.object(api, "run_cli_elevated", return_value="") as run, \
                mock.patch.object(api, "tunnel_is_active", return_value=False), \
                mock.patch.object(api, "cleanup_stale_cli_processes"):
            res = self.client.post("/api/vpn/disconnect", json={})
        worker.join(5)

        self.assertTrue(cancelled.is_set())
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.get_json()["success"])
        run.assert_called_once_with(["disconnect"], sudo_password=None)
        self.assertFalse(api.connect_cancel.is_set())

    def test_wrong_password_is_reported_as_such(self):
        err = api.SudoRequiredError("Incorrect password", incorrect=True)
        with mock.patch.object(api, "run_cli_elevated", side_effect=err), \
                mock.patch.object(api, "tunnel_is_active", return_value=False), \
                mock.patch.object(api, "cleanup_stale_cli_processes"):
            res = self.client.post("/api/vpn/disconnect", json={"sudo_password": "x"})
        body = res.get_json()
        self.assertEqual(res.status_code, 401)
        self.assertTrue(body["requires_password"])
        self.assertTrue(body["incorrect_password"])


if __name__ == "__main__":
    unittest.main()
