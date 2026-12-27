import os
import subprocess
import sys
import tempfile
import threading
import unittest

from pvpn_cli import api
from pvpn_cli.database import Database

SERVERS = [
    {"ID": "nl-1", "Name": "NL-FREE#1", "EntryCountry": "NL", "City": "Amsterdam", "Tier": 0, "Load": 35},
    {"ID": "us-1", "Name": "US-FREE#1", "EntryCountry": "US", "City": "New York", "Tier": 0, "Load": 7},
]


class DataWatchTestCase(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.previous_config = os.environ.get("PVPN_CONFIG_DIR")
        os.environ["PVPN_CONFIG_DIR"] = self.temp_dir.name
        self.db = Database()

    def tearDown(self):
        if self.previous_config is None:
            os.environ.pop("PVPN_CONFIG_DIR", None)
        else:
            os.environ["PVPN_CONFIG_DIR"] = self.previous_config
        self.temp_dir.cleanup()

    def changed_by(self, write):
        before = self.db.get_data_revisions()
        write()
        after = self.db.get_data_revisions()
        return {group for group in after if after[group] != before[group]}


class DataRevisionsTest(DataWatchTestCase):
    def test_login_certificate_and_logout_change_the_session(self):
        self.assertEqual(self.changed_by(lambda: self.db.save_session("a", "r", "uid", "user")), {"session"})
        self.assertEqual(self.changed_by(lambda: self.db.update_certificate("key", "cert", 100, 50)), {"session"})
        self.assertEqual(self.changed_by(lambda: self.db.update_certificate("key2", "cert2", 200, 150)), {"session"})
        self.assertEqual(self.changed_by(self.db.clear_session), {"session"})

    def test_token_rotation_is_not_a_change(self):
        self.db.save_session("a", "r", "uid", "user")
        self.assertEqual(self.changed_by(lambda: self.db.save_session("a2", "r2", "uid", "user")), set())

    def test_server_list_loads_and_city_names(self):
        self.assertEqual(self.changed_by(lambda: self.db.save_servers(SERVERS)), {"servers"})
        self.assertEqual(self.changed_by(lambda: self.db.save_servers(SERVERS)), set())
        swapped = [{"ID": "nl-1", "Load": 7}, {"ID": "us-1", "Load": 35}]
        self.assertEqual(self.changed_by(lambda: self.db.update_server_loads(swapped)), {"servers"})
        cities = {"US": {"New York": "Нью-Йорк"}}
        self.assertEqual(self.changed_by(lambda: self.db.update_localized_cities(cities)), {"servers"})

    def test_settings_only_change_with_their_value(self):
        self.assertEqual(self.changed_by(lambda: self.db.set_setting("kill_switch", "true")), {"settings"})
        self.assertEqual(self.changed_by(lambda: self.db.set_setting("kill_switch", "true")), set())


class PublishDataChangesTest(DataWatchTestCase):
    def setUp(self):
        super().setUp()
        self.previous_revisions = api.status_state["data_revisions"]
        api.status_state["data_revisions"] = {}
        self.event = threading.Event()
        with api.status_state["lock"]:
            api.status_state["subscribers"].append(self.event)

    def tearDown(self):
        with api.status_state["lock"]:
            api.status_state["subscribers"].remove(self.event)
        api.status_state["data_revisions"] = self.previous_revisions
        super().tearDown()

    def test_reading_the_status_does_not_count_as_a_change(self):
        # The first read may migrate old settings; later ones must not write, or the stream would loop.
        self.db.save_session("a", "r", "uid", "user")
        api.get_current_status_dict()
        self.assertEqual(self.changed_by(api.get_current_status_dict), set())

    def test_login_from_another_process_wakes_the_stream(self):
        api.get_current_status_dict()
        api.publish_data_changes(self.db)
        self.assertFalse(api.get_current_status_dict()["logged_in"])
        self.event.clear()
        self.assertFalse(api.publish_data_changes(self.db))
        self.assertFalse(self.event.is_set())

        script = ("from pvpn_cli.database import Database; "
                  "Database().save_session('a', 'r', 'uid', 'user')")
        subprocess.run([sys.executable, "-c", script], check=True,
                       cwd=os.path.dirname(os.path.abspath(__file__)))

        self.assertTrue(api.publish_data_changes(self.db))
        self.assertTrue(self.event.is_set())
        status = api.get_current_status_dict()
        self.assertTrue(status["logged_in"])
        self.assertEqual(status["data_revisions"], self.db.get_data_revisions())


if __name__ == "__main__":
    unittest.main()
