import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import live_acceptance


class LiveAcceptanceTests(unittest.TestCase):
    def test_database_connection_is_read_only(self):
        with tempfile.TemporaryDirectory() as folder:
            path = str(Path(folder) / "acceptance.db")
            with sqlite3.connect(path) as connection:
                connection.execute("CREATE TABLE sample (value INTEGER)")
                connection.execute("INSERT INTO sample(value) VALUES (1)")
            connection = live_acceptance._read_only_connection(path)
            try:
                self.assertEqual(connection.execute("SELECT value FROM sample").fetchone(), (1,))
                with self.assertRaises(sqlite3.OperationalError):
                    connection.execute("INSERT INTO sample(value) VALUES (2)")
            finally:
                connection.close()

    def test_invalid_dashboard_port_is_reported_without_network_access(self):
        with patch.dict(os.environ, {"PORT": "70000"}, clear=True):
            with patch("builtins.print"):
                self.assertFalse(live_acceptance._check_dashboard())

    def test_dashboard_probe_uses_local_login_endpoint(self):
        class Response:
            status = 200
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
        with patch.dict(os.environ, {"PORT": "5002"}, clear=True):
            with patch("live_acceptance.urllib.request.urlopen", return_value=Response()) as open_url:
                with patch("builtins.print"):
                    self.assertTrue(live_acceptance._check_dashboard())
        open_url.assert_called_once_with("http://127.0.0.1:5002/login", timeout=5)


if __name__ == "__main__":
    unittest.main()
