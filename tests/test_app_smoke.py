"""Offline Flask/database smoke tests; no EVE-NG or network probes are run."""
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
_TEMP = tempfile.TemporaryDirectory(prefix="fyp-smoke-")
DB_PATH = str(Path(_TEMP.name) / "smoke.sqlite3")
os.environ["DB_PATH"] = DB_PATH
os.environ["SECRET_KEY"] = "ci-only-test-secret-not-for-deployment"

from devices import DEVICES, get_ping_targets
from app import app


class FlaskSmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, DATABASE=DB_PATH)
        with sqlite3.connect(DB_PATH) as conn:
            conn.executescript((ROOT / "schema-1.sql").read_text(encoding="utf-8"))
            conn.executescript((ROOT / "seed-rules.sql").read_text(encoding="utf-8"))
            for device_id, device in enumerate(DEVICES, 1):
                conn.execute(
                    """INSERT INTO devices
                       (device_id,device_name,ip_address,device_type,vlan_id,location,status)
                       VALUES (?,?,?,?,?,?,?)""",
                    (device_id, device.name, device.ip, device.type, device.vlan,
                     device.name, "UNKNOWN"),
                )

    @classmethod
    def tearDownClass(cls):
        _TEMP.cleanup()

    def test_topology_and_http_routes(self):
        self.assertEqual(len(DEVICES), 11)
        self.assertNotIn("Monitoring-Node", [device.name for device in DEVICES])
        self.assertEqual(len(get_ping_targets()), 17)
        client = app.test_client()

        self.assertEqual(client.get("/health").status_code, 200)
        self.assertEqual(client.get("/login").status_code, 200)

        registered = client.post("/register", data={
            "username": "ciadmin", "password": "StrongPass123!", "role": "admin"
        })
        self.assertEqual(registered.status_code, 302)

        anonymous_client = app.test_client()
        blocked_registration = anonymous_client.get('/register')
        self.assertEqual(blocked_registration.status_code, 302)
        self.assertIn('/login', blocked_registration.headers.get('Location', ''))

        logged_in = client.post("/login", data={
            "username": "ciadmin", "password": "StrongPass123!"
        })
        self.assertEqual(logged_in.status_code, 302)

        dashboard = client.get("/")
        self.assertEqual(dashboard.status_code, 200)
        self.assertIn(b'id="healthValue"', dashboard.data)

        overview = client.get("/api/overview")
        self.assertEqual(overview.status_code, 200)
        self.assertEqual(overview.get_json()["total"], 11)

        self.assertEqual(client.get("/api/devices").status_code, 200)
        for section_path in ("/devices", "/faults", "/reports", "/logs"):
            self.assertEqual(client.get(section_path).status_code, 302)
        self.assertEqual(client.get("/api/faults").status_code, 200)
        self.assertEqual(client.get("/api/alerts?limit=10").status_code, 200)
        self.assertEqual(client.get("/api/service-checks").get_json(), [])
        self.assertEqual(client.get("/api/graph?range=1h").status_code, 200)
        self.assertEqual(client.get("/api/graph?range=invalid").status_code, 400)

        csv_response = client.get("/api/export.csv")
        self.assertEqual(csv_response.status_code, 200)
        self.assertIn("text/csv", csv_response.content_type)

        pdf_response = client.get("/api/report.pdf")
        self.assertEqual(pdf_response.status_code, 200)
        self.assertTrue(pdf_response.data.startswith(b"%PDF-1.4"))
        self.assertIn(b"Report Period:", pdf_response.data)
        self.assertIn(b"Device Summary:", pdf_response.data)


if __name__ == "__main__":
    unittest.main()
