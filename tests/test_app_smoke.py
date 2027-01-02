"""Offline Flask/database smoke tests; no EVE-NG or network probes are run."""
import csv
import io
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
_TEMP = tempfile.TemporaryDirectory(prefix="fyp-smoke-")
DB_PATH = str(Path(_TEMP.name) / "smoke.sqlite3")
os.environ["DB_PATH"] = DB_PATH
os.environ["SECRET_KEY"] = "ci-only-test-secret-not-for-deployment"
os.environ["MONITOR_POLL_INTERVAL"] = "90"

from devices import DEVICES, get_ping_targets
import app as app_module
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

    def test_legacy_monitor_is_archived_without_losing_history_or_foreign_keys(self):
        from devices import normalize_legacy_device_rows
        legacy = sqlite3.connect(":memory:")
        legacy.execute("PRAGMA foreign_keys=ON")
        legacy.executescript((ROOT / "schema-1.sql").read_text(encoding="utf-8"))
        legacy.executescript((ROOT / "seed-rules.sql").read_text(encoding="utf-8"))
        old_names = [
            ("Main-Router","router","192.168.10.1",10),
            ("Core-Switch","core_switch","192.168.10.2",10),
            ("Monitoring-Node","monitor","127.0.0.1",20),
            ("Admin-PC1","pc","192.168.10.11",10),
            ("Admin-PC2","pc","192.168.10.12",10),
            ("Lab-PC1","pc","192.168.20.15",20),
            ("Lab-PC2","pc","192.168.20.12",20),
            ("Lab-PC3","pc","192.168.20.13",20),
            ("Lab-PC4","pc","192.168.20.14",20),
            ("Library-PC1","pc","192.168.30.11",30),
            ("Library-PC2","pc","192.168.30.12",30),
            ("Server-PC","server","192.168.40.11",40),
        ]
        for device_id, row in enumerate(old_names, 1):
            legacy.execute(
                "INSERT INTO devices(device_id,device_name,device_type,ip_address,vlan_id,status) VALUES (?,?,?,?,?,?)",
                (device_id,row[0],row[1],row[2],row[3],"UNKNOWN"),
            )
        # Existing network-device history must be re-linked to its canonical ID.
        legacy.execute("INSERT INTO metrics(device_id,icmp_status) VALUES (4,1)")
        legacy.execute("INSERT INTO faults(device_id,rule_id,status,evidence) VALUES (4,'R01','open','legacy test')")
        legacy.execute("INSERT INTO fault_history(device_id,severity,message) VALUES (4,'Critical','legacy alert')")
        legacy.execute("INSERT INTO rule_firings(rule_id,device_id,result,details) VALUES ('R01',4,'fired','legacy')")
        legacy.execute("INSERT INTO metrics_hourly(device_id,hour_start,up_count,down_count) VALUES (4,'2026-12-27 01:00:00',1,0)")
        # Legacy monitoring-server evidence and evaluation references must also survive.
        legacy.execute("INSERT INTO metrics(device_id,icmp_status) VALUES (3,1)")
        legacy.execute("INSERT INTO faults(device_id,rule_id,status,evidence) VALUES (3,'R01','open','legacy monitor fault')")
        legacy.execute("INSERT INTO fault_history(device_id,severity,message) VALUES (3,'Info','legacy monitor alert')")
        legacy.execute("INSERT INTO rule_firings(rule_id,device_id,result,details) VALUES ('R01',3,'fired','legacy monitor')")
        legacy.execute("INSERT INTO metrics_hourly(device_id,hour_start,up_count,down_count) VALUES (3,'2026-12-27 01:00:00',1,0)")
        legacy.execute("INSERT INTO test_scenarios(scenario_name,injected_device_id,expected_rule_id) VALUES ('legacy scenario',3,'R01')")
        scenario_id = legacy.execute("SELECT scenario_id FROM test_scenarios").fetchone()[0]
        legacy.execute("INSERT INTO test_results(scenario_id,run_number,ground_truth,outcome) VALUES (?,1,'fault','TP')",(scenario_id,))
        normalize_legacy_device_rows(legacy.cursor())
        monitor_id = legacy.execute("SELECT device_id FROM devices WHERE device_name='Monitoring-Node'").fetchone()[0]
        self.assertEqual(legacy.execute("SELECT COUNT(*) FROM devices").fetchone()[0],12)
        self.assertEqual(legacy.execute("SELECT is_active FROM devices WHERE device_id=?",(monitor_id,)).fetchone()[0],0)
        self.assertEqual(legacy.execute("SELECT device_name FROM devices WHERE device_id=3").fetchone()[0],"Admin-PC1")
        self.assertEqual(legacy.execute("SELECT device_id FROM faults WHERE evidence='legacy test'").fetchone()[0],3)
        self.assertEqual(legacy.execute("SELECT device_id FROM faults WHERE evidence='legacy monitor fault'").fetchone()[0],monitor_id)
        self.assertEqual(legacy.execute("SELECT COUNT(*) FROM metrics WHERE device_id=?",(monitor_id,)).fetchone()[0],1)
        self.assertEqual(legacy.execute("SELECT COUNT(*) FROM fault_history WHERE device_id=?",(monitor_id,)).fetchone()[0],1)
        self.assertEqual(legacy.execute("SELECT COUNT(*) FROM rule_firings WHERE device_id=?",(monitor_id,)).fetchone()[0],1)
        self.assertEqual(legacy.execute("SELECT COUNT(*) FROM metrics_hourly WHERE device_id=?",(monitor_id,)).fetchone()[0],1)
        self.assertEqual(legacy.execute("SELECT injected_device_id FROM test_scenarios WHERE scenario_name='legacy scenario'").fetchone()[0],monitor_id)
        self.assertEqual(legacy.execute("SELECT COUNT(*) FROM test_results").fetchone()[0],1)
        self.assertEqual(legacy.execute("PRAGMA foreign_key_check").fetchall(),[])
        legacy.close()

    def test_zz_device_inventory_preserves_custom_settings_and_history(self):
        # A normal monitoring startup must not overwrite user-managed device
        # names/IPs or remove additional inventory records.
        from devices import normalize_legacy_device_rows
        legacy = sqlite3.connect(":memory:")
        legacy.executescript((ROOT / "schema-1.sql").read_text(encoding="utf-8"))
        legacy.executescript((ROOT / "seed-rules.sql").read_text(encoding="utf-8"))
        for device_id, device in enumerate(DEVICES, 1):
            legacy.execute(
                """INSERT INTO devices(device_id,device_name,ip_address,device_type,vlan_id,location,status)
                   VALUES (?,?,?,?,?,?,?)""",
                (device_id,device.name,device.ip,device.type,device.vlan,device.name,"UNKNOWN"),
            )
        legacy.execute("UPDATE devices SET device_name='Admin-Desk-A',ip_address='192.168.10.25' WHERE device_id=3")
        legacy.execute("""INSERT INTO devices(device_name,ip_address,device_type,vlan_id,location,status,is_active)
                          VALUES ('Lab-PC5','192.168.20.25','pc',20,'Lab','UNKNOWN',1)""")
        normalize_legacy_device_rows(legacy.cursor())
        row = legacy.execute("SELECT device_name,ip_address FROM devices WHERE device_id=3").fetchone()
        self.assertEqual(row, ("Admin-Desk-A","192.168.10.25"))
        self.assertEqual(legacy.execute("SELECT COUNT(*) FROM devices WHERE device_name='Lab-PC5'").fetchone()[0],1)
        self.assertEqual(legacy.execute("SELECT COUNT(*) FROM devices").fetchone()[0],12)
        legacy.close()

    def test_zzz_device_management_crud_validation_and_roles(self):
        admin = app.test_client()
        self.assertEqual(admin.post("/login", data={
            "username":"ciadmin","password":"StrongPass123!"
        }).status_code,302)
        payload = {
            "device_name":"Lab-PC5","ip_address":"192.168.20.25",
            "device_type":"pc","vlan_id":20
        }
        created = admin.post("/api/devices", json=payload)
        self.assertEqual(created.status_code,201,created.get_json())
        device_id = created.get_json()["device_id"]
        self.assertEqual(admin.post("/api/devices",json=payload).status_code,409)
        invalid = dict(payload,device_name="Invalid IPv6",ip_address="2001:db8::5")
        self.assertEqual(admin.post("/api/devices",json=invalid).status_code,400)
        wrong_vlan = dict(payload,device_name="Wrong VLAN",ip_address="192.168.30.25")
        self.assertEqual(admin.post("/api/devices",json=wrong_vlan).status_code,400)
        reserved = dict(payload,device_name="Reserved Gateway",ip_address="192.168.20.1")
        self.assertEqual(admin.post("/api/devices",json=reserved).status_code,409)
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute(
                """INSERT INTO metrics_hourly(
                    device_id,hour_start,avg_latency_ms,max_packet_loss,up_count,down_count
                ) VALUES (?,CURRENT_TIMESTAMP,5.0,10.0,1,0)""",
                (device_id,),
            )
            conn.execute(
                "UPDATE devices SET status='UP',last_checked_at=CURRENT_TIMESTAMP WHERE device_id=?",
                (device_id,),
            )
        wrong_vlan_edit = dict(payload,device_name="Lab-PC5-Updated",ip_address="192.168.30.26")
        self.assertEqual(admin.put(f"/api/devices/{device_id}",json=wrong_vlan_edit).status_code,400)
        reserved_edit = dict(payload,device_name="Lab-PC5-Updated",ip_address="192.168.20.1")
        self.assertEqual(admin.put(f"/api/devices/{device_id}",json=reserved_edit).status_code,409)
        edited = dict(payload,device_name="Lab-PC5-Updated",ip_address="192.168.20.26")
        self.assertEqual(admin.put(f"/api/devices/{device_id}",json=edited).status_code,200)
        paused = admin.post(f"/api/devices/{device_id}/active",json={"is_active":False})
        self.assertEqual(paused.status_code,200)
        inventory = admin.get("/api/devices").get_json()
        saved = next(item for item in inventory if item["id"]==device_id)
        self.assertFalse(saved["is_active"])
        self.assertEqual(saved["device_name"],"Lab-PC5-Updated")
        self.assertEqual(saved["gateway_ip"],"192.168.20.1")
        self.assertFalse(saved["can_delete"])
        self.assertEqual(saved["delete_block_reason"],"History retained")
        with sqlite3.connect(DB_PATH) as conn:
            self.assertEqual(conn.execute("SELECT is_active FROM devices WHERE device_id=?",(device_id,)).fetchone()[0],0)
        csv_export = admin.get("/api/export.csv")
        self.assertEqual(csv_export.status_code,200)
        self.assertIn(b"Inactive",csv_export.data)
        csv_text = csv_export.get_data(as_text=True).lstrip("\ufeff")
        self.assertIn(
            "Lab-PC5-Updated,192.168.20.26,PC,20,Inactive,,,",
            csv_text,
        )
        pdf_export = admin.get("/api/report.pdf")
        self.assertEqual(pdf_export.status_code,200)
        self.assertIn(b"Inactive",pdf_export.data)
        self.assertEqual(admin.post(f"/api/devices/2/active",json={"is_active":False}).status_code,403)
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute("UPDATE devices SET status='UP',last_checked_at='2027-01-01 10:00:00' WHERE device_id=?",(device_id,))
        self.assertEqual(admin.post(f"/api/devices/{device_id}/active",json={"is_active":True}).status_code,200)
        with sqlite3.connect(DB_PATH) as conn:
            status,last_checked=conn.execute("SELECT status,last_checked_at FROM devices WHERE device_id=?",(device_id,)).fetchone()
        self.assertEqual(status,"UNKNOWN")
        self.assertIsNone(last_checked)
        # Devices with history must be deactivated, never hard-deleted.
        self.assertEqual(admin.delete(f"/api/devices/{device_id}").status_code,409)
        self.assertEqual(admin.delete("/api/devices/1").status_code,409)
        temporary = dict(payload,device_name="Temporary-PC",ip_address="192.168.20.27")
        temporary_result = admin.post("/api/devices",json=temporary)
        self.assertEqual(temporary_result.status_code,201)
        temporary_id = temporary_result.get_json()["device_id"]
        temporary_inventory = admin.get("/api/devices").get_json()
        temporary_row = next(item for item in temporary_inventory if item["id"]==temporary_id)
        self.assertTrue(temporary_row["can_delete"])
        self.assertEqual(admin.delete(f"/api/devices/{temporary_id}").status_code,200)
        remaining = admin.get("/api/devices").get_json()
        self.assertNotIn(temporary_id,[item["id"] for item in remaining])

        viewer = app.test_client()
        self.assertEqual(viewer.post("/login",data={
            "username":"civiewer","password":"ViewerPass123!"
        }).status_code,302)
        self.assertEqual(viewer.post("/api/devices",json=payload).status_code,403)
        admin.get("/logout")
        viewer.get("/logout")

    def test_z_fault_resolve_requires_device_and_gateway_verification(self):
        client = app.test_client()
        logged_in = client.post("/login", data={
            "username": "ciadmin", "password": "StrongPass123!"
        })
        self.assertEqual(logged_in.status_code, 302)

        def create_fault():
            with sqlite3.connect(DB_PATH) as conn:
                cur = conn.execute(
                    "INSERT INTO faults(device_id,rule_id,status,evidence) VALUES (5,'R01','open','test evidence')"
                )
                return cur.lastrowid

        fault_id = create_fault()
        detail = client.get(f"/fault/{fault_id}")
        self.assertEqual(detail.status_code, 200)
        self.assertIn(b"Back to Faults", detail.data)
        self.assertIn(b"Resolve with Verification", detail.data)
        self.assertNotIn(b"R01:", detail.data)
        self.assertIn(b"Pending resolution verification", detail.data)
        with patch.object(app_module, "ping_ip_details", side_effect=[
            (0, None, 100.0, 3, 0), (1, 1.2, 0.0, 1, 1)
        ]) as ping:
            response = client.post(f"/api/fault/{fault_id}/resolve")
        self.assertEqual(response.status_code, 409)
        self.assertEqual(
            response.get_json()["error"],
            "Lab-PC1 is still unreachable. Fault cannot be resolved yet.",
        )
        self.assertEqual(ping.call_args_list[0].kwargs["count"], 3)
        self.assertEqual(ping.call_args_list[1].kwargs["count"], 1)
        with sqlite3.connect(DB_PATH) as conn:
            self.assertEqual(conn.execute(
                "SELECT status FROM faults WHERE fault_id=?", (fault_id,)
            ).fetchone()[0], "open")

        fault_id = create_fault()
        with patch.object(app_module, "ping_ip_details", side_effect=[
            (0, None, 100.0, 3, 0), (0, None, 100.0, 1, 0)
        ]):
            response = client.post(f"/api/fault/{fault_id}/resolve")
        self.assertEqual(response.status_code, 409)
        with sqlite3.connect(DB_PATH) as conn:
            status, rule_id, evidence = conn.execute(
                "SELECT status,rule_id,evidence FROM faults WHERE fault_id=?", (fault_id,)
            ).fetchone()
        self.assertEqual(status, "open")
        self.assertEqual(rule_id, "R01")
        self.assertEqual(evidence, "test evidence")
        active_faults = client.get("/api/faults").get_json()
        endpoint_fault = next(item for item in active_faults if item["fault_id"] == fault_id)
        self.assertEqual(endpoint_fault["rule_name"], "Device Unreachable")
        detail_data = client.get(f"/api/faults/{fault_id}").get_json()
        self.assertTrue(detail_data["duration"])

        with sqlite3.connect(DB_PATH) as conn:
            gateway_fault_id = conn.execute(
                "INSERT INTO faults(device_id,rule_id,status,evidence) VALUES (1,'R02','open','shared gateway test')"
            ).lastrowid
        with patch.object(app_module, "ping_ip_details", side_effect=[
            (1,1.0,0.0,1,1),(1,1.0,0.0,1,1),(0,None,100.0,1,0),(1,1.0,0.0,1,1)
        ]) as gateway_ping:
            gateway_still_down = client.post(f"/api/fault/{gateway_fault_id}/resolve")
        self.assertEqual(gateway_still_down.status_code,409)
        self.assertIn("VLAN gateways",gateway_still_down.get_json()["error"])
        self.assertEqual(gateway_ping.call_count,4)
        with sqlite3.connect(DB_PATH) as conn:
            self.assertEqual(conn.execute(
                "SELECT status FROM faults WHERE fault_id=?",(gateway_fault_id,)
            ).fetchone()[0],"open")
        with patch.object(app_module, "ping_ip_details", side_effect=[
            (1,1.0,0.0,1,1),(1,1.0,0.0,1,1),(1,1.0,0.0,1,1),(1,1.0,0.0,1,1)
        ]):
            resolved_gateway = client.post(f"/api/fault/{gateway_fault_id}/resolve")
        self.assertEqual(resolved_gateway.status_code,200)
        self.assertIn("All four VLAN gateways",resolved_gateway.get_json()["verification"])

        with sqlite3.connect(DB_PATH) as conn:
            service_fault_id = conn.execute(
                "INSERT INTO faults(device_id,rule_id,status,evidence) VALUES (5,'R26','open','service recovery test')"
            ).lastrowid
        with patch.object(app_module, "ping_ip_details") as service_ping:
            service_resolve = client.post(f"/api/fault/{service_fault_id}/resolve")
        self.assertEqual(service_resolve.status_code,409)
        service_ping.assert_not_called()
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute("DELETE FROM faults WHERE fault_id IN (?,?)",(gateway_fault_id,service_fault_id))

        fault_id = create_fault()
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute("UPDATE faults SET severity='Major' WHERE fault_id=?", (fault_id,))
            expected_severity_counts = conn.execute(
                "SELECT SUM(CASE WHEN COALESCE(f.severity,r.severity)='Critical' THEN 1 ELSE 0 END),"
                "SUM(CASE WHEN COALESCE(f.severity,r.severity) IN ('Major','Minor','Warning') THEN 1 ELSE 0 END) "
                "FROM faults f LEFT JOIN rules r ON r.rule_id=f.rule_id "
                "WHERE f.status IN ('open','acknowledged')"
            ).fetchone()
            conn.execute(
                "INSERT INTO fault_history(device_id,severity,message,event_type) "
                "VALUES (5,'Critical','[R01] Device Unreachable: controlled test','Fault Detected')"
            )
        detection_alert = next(
            item for item in client.get("/api/alerts?limit=20").get_json()
            if item["event_type"] == "Fault Detected" and item["device_id"] == 5
        )
        self.assertEqual(detection_alert["severity"], "Major")
        self.assertNotIn("R01", detection_alert["message"])
        overview_counts = client.get("/api/overview").get_json()
        self.assertEqual(overview_counts["critical"], expected_severity_counts[0] or 0)
        self.assertEqual(overview_counts["warning"], expected_severity_counts[1] or 0)
        acknowledged = client.post(f"/api/fault/{fault_id}/acknowledge")
        self.assertEqual(acknowledged.status_code, 200)
        with sqlite3.connect(DB_PATH) as conn:
            ack_event = conn.execute(
                "SELECT event_type FROM fault_history WHERE device_id=5 ORDER BY alert_id DESC LIMIT 1"
            ).fetchone()[0]
        self.assertEqual(ack_event, "Fault Acknowledged")

        with patch.object(app_module, "ping_ip_details", side_effect=[
            (1, 2.1, 0.0, 3, 3), (1, 1.0, 0.0, 1, 1)
        ]):
            response = client.post(f"/api/fault/{fault_id}/resolve")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["status"], "resolved")
        with sqlite3.connect(DB_PATH) as conn:
            status, resolved_by, verification = conn.execute(
                "SELECT status,resolved_by,resolution_verification FROM faults WHERE fault_id=?",
                (fault_id,),
            ).fetchone()
            device_status = conn.execute(
                "SELECT status FROM devices WHERE device_id=5"
            ).fetchone()[0]
        self.assertEqual(status, "resolved")
        self.assertEqual(device_status, "UP")
        self.assertEqual(resolved_by, "ciadmin")
        self.assertIn("replied to 3 verification pings", verification)
        with sqlite3.connect(DB_PATH) as conn:
            lifecycle_events = conn.execute(
                "SELECT event_type,COUNT(*) FROM fault_history WHERE device_id=5 "
                "AND event_type IN ('Fault Resolved','Device Recovered') GROUP BY event_type"
            ).fetchall()
        self.assertEqual(dict(lifecycle_events), {"Fault Resolved": 1, "Device Recovered": 1})

    def test_fault_duration_uses_utc_like_sqlite_timestamps(self):
        client = app.test_client()
        with sqlite3.connect(DB_PATH) as conn:
            admin_exists = conn.execute(
                "SELECT 1 FROM users WHERE username='ciadmin'"
            ).fetchone()
        if not admin_exists:
            self.assertEqual(client.post("/register", data={
                "username": "ciadmin", "password": "StrongPass123!", "role": "admin"
            }).status_code, 302)
        self.assertEqual(client.post("/login", data={
            "username": "ciadmin", "password": "StrongPass123!"
        }).status_code, 302)
        with sqlite3.connect(DB_PATH) as conn:
            fault_id = conn.execute(
                "INSERT INTO faults(device_id,rule_id,status,detected_at,evidence) "
                "VALUES (1,'R02','open','2027-01-01 13:00:00','UTC duration regression')"
            ).lastrowid

        class OffsetClock(datetime):
            @classmethod
            def now(cls, tz=None):
                # Simulate the server's UTC+5 local clock.
                return cls(2027, 1, 1, 18, 0, 0)

            @classmethod
            def utcnow(cls):
                return cls(2027, 1, 1, 13, 0, 0)

        try:
            with patch.object(app_module, "datetime", OffsetClock):
                self.assertEqual(
                    app_module.format_fault_duration("2027-01-01 13:00:00"),
                    "0m",
                )
                with patch.object(app_module, "ping_ip_details", side_effect=[
                    (1, 1.0, 0.0, 1, 1), (1, 1.0, 0.0, 1, 1),
                    (1, 1.0, 0.0, 1, 1), (1, 1.0, 0.0, 1, 1)
                ]):
                    response = client.post(f"/api/fault/{fault_id}/resolve")
            self.assertEqual(response.status_code, 200)
            with sqlite3.connect(DB_PATH) as conn:
                message = conn.execute(
                    "SELECT message FROM fault_history WHERE device_id=1 "
                    "AND event_type='Fault Resolved' ORDER BY alert_id DESC LIMIT 1"
                ).fetchone()[0]
            self.assertIn("0m", message)
        finally:
            with sqlite3.connect(DB_PATH) as conn:
                conn.execute(
                    "DELETE FROM fault_history WHERE device_id=1 AND event_type IN ('Fault Resolved','Condition Recovered') "
                    "AND message LIKE 'Manually resolved in 0m - All four VLAN gateways%'"
                )
                conn.execute("DELETE FROM faults WHERE evidence='UTC duration regression'")
                conn.execute(
                    "UPDATE devices SET status='UNKNOWN',last_checked_at=NULL WHERE device_id=1"
                )

    def test_fault_titles_and_explanation_fields_are_consistent(self):
        client = app.test_client()
        with client.session_transaction() as session:
            session["user_id"] = 999
            session["username"] = "fault-title-test"
            session["role"] = "admin"
        cases = [
            (1,"R02","Gateway Unreachable"),
            (1,"R06","Router Uplink Failure"),
            (3,"R09","VLAN Unreachable"),
            (11,"R13","Server Room Failure"),
        ]
        fault_ids = []
        with sqlite3.connect(DB_PATH) as conn:
            for device_id,rule_id,_ in cases:
                fault_ids.append(conn.execute(
                    "INSERT INTO faults(device_id,rule_id,status,evidence) VALUES (?,?, 'open', ?)",
                    (device_id,rule_id,rule_id+" synthetic evidence"),
                ).lastrowid)
        try:
            active = {item["id"]:item for item in client.get("/api/faults").get_json()}
            for fault_id,(_,rule_id,expected_title) in zip(fault_ids,cases):
                self.assertEqual(active[fault_id]["rule_name"],expected_title)
                detail = client.get(f"/api/faults/{fault_id}").get_json()
                self.assertEqual(detail["rule_name"],expected_title)
                self.assertTrue(detail["probable_cause"])
                self.assertTrue(detail["recommended_action"])
                self.assertTrue(detail["verification_step"])
                self.assertTrue(detail["evidence"])
            pdf = client.get("/api/report.pdf")
            self.assertEqual(pdf.status_code,200)
            for _,_,expected_title in cases:
                self.assertIn(expected_title.encode("utf-8"),pdf.data)
        finally:
            with sqlite3.connect(DB_PATH) as conn:
                conn.executemany(
                    "DELETE FROM faults WHERE fault_id=?",
                    [(fault_id,) for fault_id in fault_ids],
                )

    def test_fault_duration_uses_compact_readable_units(self):
        self.assertEqual(
            app_module.format_fault_duration(
                "2027-01-01 00:00:00", "2027-01-03 03:09:59"
            ),
            "2d 3h 9m",
        )
        self.assertEqual(
            app_module.format_fault_duration(
                "2027-01-01 00:00:00", "2027-01-01 16:09:59"
            ),
            "16h 9m",
        )
        self.assertEqual(
            app_module.format_fault_duration(
                "2027-01-01 00:00:00", "2027-01-01 00:45:59"
            ),
            "45m",
        )
        self.assertEqual(
            app_module.format_fault_duration(
                "2027-01-01 00:00:00", "2027-01-01 00:00:35"
            ),
            "35s",
        )
        self.assertEqual(
            app_module.format_fault_duration("not-a-timestamp", "also-invalid"),
            "—",
        )

    def test_overview_does_not_fabricate_zero_health_before_first_poll(self):
        client = app.test_client()
        with client.session_transaction() as session:
            session["user_id"] = 999
            session["username"] = "no-data-health-test"
            session["role"] = "admin"
        with sqlite3.connect(DB_PATH) as conn:
            original = conn.execute(
                "SELECT device_id,status,last_checked_at FROM devices"
            ).fetchall()
            conn.execute(
                "UPDATE devices SET status='UNKNOWN',last_checked_at=NULL WHERE COALESCE(is_active,1)=1"
            )
        try:
            overview = client.get("/api/overview").get_json()
            self.assertIsNone(overview["health"])
            self.assertEqual(overview["unknown"],11)
            self.assertIsNone(overview["last_updated"])
        finally:
            with sqlite3.connect(DB_PATH) as conn:
                conn.executemany(
                    "UPDATE devices SET status=?,last_checked_at=? WHERE device_id=?",
                    [(status,last_checked,device_id) for device_id,status,last_checked in original],
                )

    def test_overview_and_device_api_expose_confirming_degraded_and_offline_counts(self):
        client = app.test_client()
        with client.session_transaction() as session:
            session["user_id"] = 999
            session["username"] = "device-state-test"
            session["role"] = "admin"
        ids = (3,4,5)
        with sqlite3.connect(DB_PATH) as conn:
            original = conn.execute(
                "SELECT device_id,status FROM devices WHERE device_id IN (3,4,5)"
            ).fetchall()
            conn.execute("UPDATE devices SET status='CONFIRMING' WHERE device_id=3")
            conn.execute("UPDATE devices SET status='DEGRADED' WHERE device_id=4")
            conn.execute("UPDATE devices SET status='DOWN' WHERE device_id=5")
        try:
            overview = client.get("/api/overview").get_json()
            self.assertEqual(overview["confirming"],1)
            self.assertEqual(overview["degraded"],1)
            self.assertEqual(overview["offline"],1)
            devices = client.get("/api/devices").get_json()
            states = {item["id"]:item for item in devices}
            self.assertEqual(states[3]["status_label"],"Confirming")
            self.assertEqual(states[4]["status_label"],"Degraded")
            self.assertEqual(states[5]["status_label"],"Offline")
        finally:
            with sqlite3.connect(DB_PATH) as conn:
                conn.executemany(
                    "UPDATE devices SET status=? WHERE device_id=?",
                    [(status,device_id) for device_id,status in original],
                )

    def test_overview_prefers_latest_monitoring_logs_over_hourly_latency(self):
        client = app.test_client()
        with client.session_transaction() as session:
            session["user_id"] = 999
            session["username"] = "latest-poll-test"
            session["role"] = "admin"
        marker = "2098-01-02 10:00:00"
        with sqlite3.connect(DB_PATH) as conn:
            conn.executemany(
                """INSERT INTO monitoring_logs
                   (device_id,timestamp,ip_address,vlan_id,status,sent_count,
                    received_count,packet_loss_percent,latency_ms,message)
                   VALUES (?,?,?,?, 'UP',5,5,0,?,'overview latest-poll test')""",
                [
                    (3,marker,"192.168.10.11",10,2.0),
                    (4,marker,"192.168.10.12",10,2.4),
                ],
            )
            conn.execute(
                """INSERT INTO metrics_hourly
                   (device_id,hour_start,device_sample_count,device_up_count,
                    device_latency_samples,device_latency_total_ms)
                   VALUES (3,?,1,0,1,999)""",
                (marker,),
            )
        try:
            response = client.get("/api/overview")
            self.assertEqual(response.status_code,200)
            self.assertEqual(response.get_json()["avg_latency"],2.2)
        finally:
            with sqlite3.connect(DB_PATH) as conn:
                conn.execute(
                    "DELETE FROM monitoring_logs WHERE message='overview latest-poll test'"
                )
                conn.execute(
                    "DELETE FROM metrics_hourly WHERE device_id=3 AND hour_start=?",
                    (marker,),
                )

    def test_overview_never_uses_fault_only_metrics_as_network_latency(self):
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.execute(
                "INSERT INTO metrics(device_id,icmp_status,latency_ms,packet_loss_percent,sent_count,received_count) "
                "VALUES (5,0,999.0,100.0,5,0)"
            )
            metric_id = cursor.lastrowid
        try:
            client = app.test_client()
            with client.session_transaction() as session:
                session["user_id"] = 999
                session["username"] = "analytics-test"
                session["role"] = "admin"
            response = client.get("/api/overview")
            self.assertEqual(response.status_code, 200)
            self.assertIsNone(response.get_json()["avg_latency"])
        finally:
            with sqlite3.connect(DB_PATH) as conn:
                conn.execute("DELETE FROM metrics WHERE metric_id=?", (metric_id,))

    def test_graph_uses_complete_device_level_poll_logs_without_fault_bias(self):
        timestamp = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
        with sqlite3.connect(DB_PATH) as conn:
            for device_id in range(1, 12):
                target_count = 4 if device_id in (1, 2) else 1
                is_up = device_id <= 6
                for target_index in range(target_count):
                    ip = (
                        f"192.168.{10 if device_id <= 4 else 20 if device_id <= 8 else 30 if device_id <= 10 else 40}."
                        f"{100 + device_id * 4 + target_index}"
                    )
                    conn.execute(
                        """INSERT INTO monitoring_logs(
                            device_id,timestamp,ip_address,vlan_id,status,sent_count,
                            received_count,packet_loss_percent,latency_ms,message
                        ) VALUES (?,?,?,?,?,?,?,?,?,?)""",
                        (device_id,timestamp,ip,10 if device_id <= 4 else 20 if device_id <= 8
                         else 30 if device_id <= 10 else 40,"UP" if is_up else "DOWN",
                         5,5 if is_up else 0,0.0 if is_up else 100.0,
                         2.0 if is_up else None,"synthetic analytics regression sample"),
                    )
            # Fault-only metric rows must not be mixed into the healthy monitoring
            # stream and distort availability or packet-loss history.
            fault_metric = conn.execute(
                "INSERT INTO metrics(device_id,icmp_status,latency_ms,packet_loss_percent,sent_count,received_count) "
                "VALUES (7,0,NULL,100,5,0)"
            )
            fault_metric_id = fault_metric.lastrowid
        try:
            client = app.test_client()
            with client.session_transaction() as session:
                session["user_id"] = 999
                session["username"] = "analytics-test"
                session["role"] = "admin"
            response = client.get("/api/graph?range=1h")
            self.assertEqual(response.status_code, 200)
            points = response.get_json()["points"]
            self.assertEqual(len(points), 1)
            point = points[0]
            self.assertEqual((point["online"], point["total"]), (6, 11))
            self.assertEqual(point["availability"], 54.5)
            self.assertEqual(point["packet_loss"], 29.4)
            self.assertEqual(point["latency"], 2.0)
        finally:
            with sqlite3.connect(DB_PATH) as conn:
                conn.execute("DELETE FROM monitoring_logs WHERE timestamp=?", (timestamp,))
                conn.execute("DELETE FROM metrics WHERE metric_id=?", (fault_metric_id,))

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
        self.assertIn("no-store", dashboard.headers.get("Cache-Control", ""))

        invalid_client = app.test_client()
        invalid_login = invalid_client.post("/login", data={
            "username": "ciadmin", "password": "incorrect-password"
        })
        self.assertEqual(invalid_login.status_code, 200)
        self.assertIn(b"Invalid username or password", invalid_login.data)
        with sqlite3.connect(DB_PATH) as conn:
            password_hash = conn.execute(
                "SELECT password_hash FROM users WHERE username='ciadmin'"
            ).fetchone()[0]
        self.assertNotEqual(password_hash, "StrongPass123!")
        self.assertTrue(password_hash.startswith("$2"))

        viewer_created = client.post("/register", data={
            "username": "civiewer", "password": "ViewerPass123!", "role": "viewer"
        })
        self.assertEqual(viewer_created.status_code, 302)
        viewer_client = app.test_client()
        viewer_login = viewer_client.post("/login", data={
            "username": "civiewer", "password": "ViewerPass123!"
        })
        self.assertEqual(viewer_login.status_code, 302)
        self.assertEqual(viewer_client.get("/api/overview").status_code, 200)
        self.assertEqual(viewer_client.post("/api/scan").status_code, 403)
        self.assertEqual(viewer_client.post("/api/fault/999/resolve").status_code, 403)
        self.assertEqual(viewer_client.get("/logout").status_code, 302)
        self.assertEqual(viewer_client.get("/api/overview").status_code, 401)
        expired_client = app.test_client()
        self.assertEqual(expired_client.post("/login", data={
            "username": "ciadmin", "password": "StrongPass123!"
        }).status_code, 302)
        original_lifetime = app.config["PERMANENT_SESSION_LIFETIME"]
        try:
            app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(seconds=-1)
            self.assertEqual(expired_client.get("/api/overview").status_code, 401)
        finally:
            app.config["PERMANENT_SESSION_LIFETIME"] = original_lifetime

        dashboard = client.get("/")
        self.assertEqual(dashboard.status_code, 200)
        self.assertIn(b'id="healthValue"', dashboard.data)

        overview = client.get("/api/overview")
        self.assertEqual(overview.status_code, 200)
        self.assertEqual(overview.get_json()["total"], 11)

        settings = client.get("/api/settings")
        self.assertEqual(settings.status_code, 200)
        self.assertEqual(settings.get_json()["server_poll_interval"], 90)
        self.assertEqual(settings.get_json()["browser_refresh_options"], [15, 30, 60, 120])
        self.assertFalse(settings.get_json()["server_poll_configurable"])
        self.assertIn(b'id="browserRefresh"', dashboard.data)
        self.assertIn(b'id="serverPollValue"', dashboard.data)

        device_response = client.get("/api/devices")
        self.assertEqual(device_response.status_code, 200)
        first_device = device_response.get_json()[0]
        self.assertEqual(first_device["device_type_label"], "Router")
        self.assertIn(first_device["status_label"], ("Unknown", "Online", "Offline"))
        vlan20_devices = client.get("/api/devices?vlan=20").get_json()
        self.assertTrue(vlan20_devices)
        self.assertTrue(all(device["vlan_id"] == 20 for device in vlan20_devices))
        self.assertFalse(any(device["device_type"] in ("router", "core_switch") for device in vlan20_devices))
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute(
                """INSERT INTO monitoring_logs(
                    device_id,timestamp,ip_address,vlan_id,status,sent_count,
                    received_count,packet_loss_percent,latency_ms,message
                ) VALUES (5,?,?,?,?,?,?,?,?,?)""",
                ("2026-12-27 10:15:00", "192.168.20.15", 20, "UP", 5, 4,
                 20.0, 2.35, "ICMP reachable; 20.00% packet loss"),
            )
        logs = client.get("/api/logs?page=1&search=Lab&date=2026-12-27")
        self.assertEqual(logs.status_code, 200)
        self.assertEqual(logs.get_json()["per_page"], 64)
        self.assertIn("items", logs.get_json())
        self.assertEqual(
            [column["key"] for column in logs.get_json()["columns"]],
            ["timestamp", "device", "ip_address_assigned", "vlan_id", "icmp_status",
             "sent_count", "received_count", "latency_ms", "packet_loss_percent", "message"],
        )
        self.assertEqual(logs.get_json()["items"][0]["sent_count"], 5)
        self.assertEqual(logs.get_json()["items"][0]["received_count"], 4)
        self.assertEqual(logs.get_json()["items"][0]["icmp_status"], "Online")
        self.assertEqual(logs.get_json()["items"][0]["message"],
                         "ICMP reachable; 20.00% packet loss")
        section_titles = {
            "/devices": b"Device Inventory",
            "/faults": b"Active Faults &amp; Diagnosis",
            "/reports": b"Network Reports &amp; Analytics",
            "/logs": b"Monitoring Logs",
            "/evaluation": b"System Evaluation",
            "/services": b"Service Monitoring",
            "/settings": b"Application Settings",
        }
        for section_path, expected_title in section_titles.items():
            section_response = client.get(section_path)
            self.assertEqual(section_response.status_code, 200)
            self.assertIn(expected_title, section_response.data)
        self.assertEqual(client.get("/api/faults").status_code, 200)
        self.assertEqual(client.get("/api/alerts?limit=10").status_code, 200)
        self.assertEqual(client.get("/api/service-checks").get_json(), [])
        service_targets = (
            "CI-TCP-192.0.2.10:22",
            "http://service-fixture.test/health",
            "http://invalid-port-fixture.test:99999/health",
            "http://[invalid-ipv6-fixture/health",
            "192.0.2.53 -> example.test",
            "192.0.2.67",
            "switch-fixture",
        )
        try:
            with sqlite3.connect(DB_PATH) as conn:
                conn.executemany(
                    """INSERT INTO service_checks(
                        check_type,target,status,latency_ms,details,checked_at
                    ) VALUES (?,?,?,?,?,?)""",
                    [
                        ("TCP","192.0.2.10:22","UP",1.25,"TCP connection accepted","2099-01-01 00:00:05"),
                        ("HTTP","http://service-fixture.test/health","UP",2.50,"HTTP response 200","2099-01-01 00:00:04"),
                        ("HTTP","http://invalid-port-fixture.test:99999/health","ERROR",None,"Invalid configured port","2099-01-01 00:00:00"),
                        ("HTTP","http://[invalid-ipv6-fixture/health","ERROR",None,"Malformed URL","2099-01-01 00:00:00"),
                        ("DNS","192.0.2.53 -> example.test","UP",3.75,"DNS response received","2099-01-01 00:00:03"),
                        ("DHCP","192.0.2.67","UP",4.00,"DHCPINFORM response","2099-01-01 00:00:02"),
                        ("SNMP","switch-fixture","UP",5.00,"SNMP_HOST=192.0.2.2; system description","2099-01-01 00:00:01"),
                    ],
                )
            service_rows = client.get("/api/service-checks").get_json()
            tcp_row = next(row for row in service_rows if row["check_type"] == "TCP")
            http_row = next(row for row in service_rows if row["check_type"] == "HTTP")
            dns_row = next(row for row in service_rows if row["check_type"] == "DNS")
            dhcp_row = next(row for row in service_rows if row["check_type"] == "DHCP")
            snmp_row = next(row for row in service_rows if row["check_type"] == "SNMP")
            self.assertEqual((tcp_row["host_label"],tcp_row["port_label"]),("192.0.2.10","22"))
            self.assertEqual((http_row["host_label"],http_row["port_label"]),("service-fixture.test","80"))
            invalid_http_rows = [row for row in service_rows if row["check_type"] == "HTTP" and row["status"] == "ERROR"]
            self.assertEqual(len(invalid_http_rows), 2)
            self.assertTrue(all(row["host_label"] == "Invalid target" and row["port_label"] == "Invalid" for row in invalid_http_rows))
            self.assertEqual((dns_row["host_label"],dns_row["port_label"]),("192.0.2.53","53/UDP"))
            self.assertEqual((dhcp_row["host_label"],dhcp_row["port_label"]),("192.0.2.67","67/UDP"))
            self.assertEqual((snmp_row["host_label"],snmp_row["port_label"]),("192.0.2.2","161/UDP"))
            self.assertEqual(tcp_row["response_label"],"1.25 ms")
        finally:
            with sqlite3.connect(DB_PATH) as conn:
                conn.executemany("DELETE FROM service_checks WHERE target=?",[(target,) for target in service_targets])
        for graph_range in ("1h", "6h", "24h", "7d"):
            graph_response = client.get("/api/graph?range=" + graph_range)
            self.assertEqual(graph_response.status_code, 200, graph_range)
            self.assertEqual(graph_response.get_json()["range"], graph_range)
        self.assertEqual(client.get("/api/graph?range=invalid").status_code, 400)

        # Availability history must use one observation per logical device,
        # not the 17 interface/target probes.
        hour_start = datetime.now().strftime("%Y-%m-%d %H:00:00")
        with sqlite3.connect(DB_PATH) as conn:
            for device_id in range(1, 12):
                is_up = 1 if device_id <= 6 else 0
                conn.execute(
                    """INSERT INTO metrics_hourly(
                           device_id,hour_start,device_sample_count,device_up_count,device_down_count)
                       VALUES (?,?,?,?,?)""",
                    (device_id, hour_start, 1, is_up, 1 - is_up),
                )
        graph = client.get("/api/graph?range=1h").get_json()
        availability_points = [
            point["availability"] for point in graph["points"]
            if point["availability"] is not None
        ]
        self.assertEqual(availability_points, [54.5])
        hourly_point = next(point for point in graph["points"] if point["availability"] is not None)
        self.assertEqual((hourly_point["online"], hourly_point["total"]), (6, 11))

        with sqlite3.connect(DB_PATH) as conn:
            conn.execute(
                "UPDATE devices SET status='UP',last_checked_at=? WHERE device_id=1",
                ("2027-01-01 12:00:00",),
            )
            conn.execute(
                """UPDATE metrics_hourly
                   SET device_latency_total_ms=10,device_latency_samples=2,
                       device_sent_count=10,device_received_count=8
                   WHERE device_id=1""",
            )
            conn.executemany(
                """INSERT INTO monitoring_logs(
                    device_id,timestamp,ip_address,vlan_id,status,sent_count,
                    received_count,packet_loss_percent,latency_ms,message
                ) VALUES (1,?,?,?,?,5,4,20.0,5.0,'CSV router latest-poll sample')""",
                [
                    ("2027-01-01 12:00:00","192.168.10.1",10,"UP"),
                    ("2027-01-01 12:00:00","192.168.20.1",20,"UP"),
                    ("2027-01-01 12:00:00","192.168.30.1",30,"UP"),
                    ("2027-01-01 12:00:00","192.168.40.1",40,"UP"),
                ],
            )
        overview_after_check = client.get("/api/overview").get_json()
        self.assertEqual(overview_after_check["last_updated"], "2027-01-01 12:00:00")
        csv_response = client.get("/api/export.csv")
        self.assertEqual(csv_response.status_code, 200)
        self.assertIn("text/csv", csv_response.content_type)
        csv_text = csv_response.get_data(as_text=True)
        self.assertIn(
            "Device Name,IP Address,Type,VLAN,Status,Latency (ms),Packet Loss (%),Last Checked",
            csv_text,
        )
        self.assertIn("Main-Router,192.168.10.1,Router,10,Online,5.0,20.0,2027-01-01 12:00:00",
                      csv_text)

        pdf_response = client.get("/api/report.pdf")
        self.assertEqual(pdf_response.status_code, 200)
        self.assertTrue(pdf_response.data.startswith(b"%PDF-1.4"))
        self.assertIn(b"Report Period:", pdf_response.data)
        self.assertIn(b"DEVICE INVENTORY", pdf_response.data)
        self.assertIn(b"Availability:", pdf_response.data)
        self.assertIn(b"Average Latency:", pdf_response.data)
        self.assertIn(b"Packet Loss:", pdf_response.data)
        self.assertIn(b"FAULT LIFECYCLE HISTORY", pdf_response.data)

        ranged_pdf = client.get("/api/report.pdf?start_date=2026-12-01&end_date=2026-12-27")
        self.assertEqual(ranged_pdf.status_code, 200)
        self.assertIn(b"2026-12-01 to 2026-12-27", ranged_pdf.data)
        self.assertIn(b"Metric History:", ranged_pdf.data)
        self.assertEqual(client.get("/api/report.pdf?start_date=bad-date").status_code, 400)
        self.assertEqual(client.get("/api/report.pdf?start_date=2027-1-2").status_code,400)
        self.assertEqual(
            client.get("/api/report.pdf?start_date=2026-12-28&end_date=2026-12-27").status_code,
            400,
        )
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute(
                "DELETE FROM monitoring_logs WHERE message='CSV router latest-poll sample'"
            )


    def test_evaluation_uses_core_switch_vlan_rule_as_expected_detection(self):
        client = app.test_client()
        with client.session_transaction() as session:
            session["user_id"] = 999
            session["username"] = "core-evaluation-rule-test"
            session["role"] = "admin"
        with sqlite3.connect(DB_PATH) as conn:
            original = conn.execute(
                "SELECT status,last_checked_at FROM devices WHERE device_id=2"
            ).fetchone()
            conn.execute(
                "UPDATE devices SET status='UP',last_checked_at=CURRENT_TIMESTAMP WHERE device_id=2"
            )
        try:
            response = client.post("/api/evaluation/start",json={
                "device_id":2,"expected_status":"DOWN"
            })
            self.assertEqual(response.status_code,201,response.get_json())
            scenario_id=response.get_json()["scenario_id"]
            with sqlite3.connect(DB_PATH) as conn:
                expected_rule=conn.execute(
                    "SELECT expected_rule_id FROM test_scenarios WHERE scenario_id=?",
                    (scenario_id,),
                ).fetchone()[0]
                conn.execute("DELETE FROM test_scenarios WHERE scenario_id=?",(scenario_id,))
            self.assertEqual(expected_rule,"R07")
        finally:
            with sqlite3.connect(DB_PATH) as conn:
                conn.execute(
                    "UPDATE devices SET status=?,last_checked_at=? WHERE device_id=2",
                    original,
                )

    def test_z_evaluation_workflow_records_all_confusion_matrix_outcomes(self):
        client = app.test_client()
        logged_in = client.post("/login", data={
            "username": "ciadmin", "password": "StrongPass123!"
        })
        self.assertEqual(logged_in.status_code, 302)
        self.assertEqual(client.get("/evaluation").status_code, 200)

        with sqlite3.connect(DB_PATH) as conn:
            saved_device_states = {
                row[0]: row[1:] for row in conn.execute(
                    "SELECT device_id,status,last_checked_at,is_active FROM devices WHERE device_id IN (3,4,6,7,8,9,10,11)"
                ).fetchall()
            }
        scenario_ids = []
        initial = client.get("/api/stats").get_json()
        self.assertEqual(initial["metrics_status"], "not_enough_test_data")
        self.assertIsNone(initial["precision"])
        self.assertIsNone(initial["recall"])
        self.assertIsNone(initial["f1"])

        def run_case(device_id, expected, inject_fault):
            with sqlite3.connect(DB_PATH) as conn:
                conn.execute(
                    "UPDATE devices SET status='UP',last_checked_at=CURRENT_TIMESTAMP WHERE device_id=?",
                    (device_id,),
                )
            started = client.post("/api/evaluation/start", json={
                "device_id": device_id, "expected_status": expected
            })
            self.assertEqual(started.status_code, 201, started.get_json())
            scenario_id = started.get_json()["scenario_id"]
            scenario_ids.append(scenario_id)
            premature = client.post(f"/api/evaluation/{scenario_id}/complete")
            self.assertEqual(premature.status_code, 409, premature.get_json())
            with sqlite3.connect(DB_PATH) as conn:
                device = conn.execute(
                    "SELECT ip_address,vlan_id FROM devices WHERE device_id=?",(device_id,)
                ).fetchone()
                conn.execute(
                    """INSERT INTO monitoring_logs(
                        device_id,timestamp,ip_address,vlan_id,status,sent_count,
                        received_count,packet_loss_percent,latency_ms,message
                    ) VALUES (?,CURRENT_TIMESTAMP,?,?,?,?,?,?,?,?)""",
                    (device_id,device[0],device[1],
                     "DOWN" if expected=="DOWN" else "UP",5,0 if expected=="DOWN" else 5,
                     100.0 if expected=="DOWN" else 0.0,
                     None if expected=="DOWN" else 2.0,"controlled evaluation sample"),
                )
                if inject_fault:
                    fault_rule = inject_fault if isinstance(inject_fault,str) else "R01"
                    conn.execute(
                        "INSERT INTO faults(device_id,rule_id,status,evidence) VALUES (?,?,'open','controlled evaluation fault')",
                        (device_id,fault_rule),
                    )
            completed = client.post(f"/api/evaluation/{scenario_id}/complete")
            self.assertEqual(completed.status_code, 200, completed.get_json())
            return completed.get_json()["outcome"]

        self.assertEqual(run_case(3, "DOWN", True), "TP")
        self.assertEqual(run_case(4, "UP", True), "FP")
        self.assertEqual(run_case(6, "DOWN", False), "FN")
        self.assertEqual(run_case(10, "UP", False), "TN")
        self.assertEqual(run_case(11, "DOWN", "R26"), "FN")
        # A fault that existed before the test starts must not count as a new detection.
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute("UPDATE devices SET status='UP' WHERE device_id=7")
            conn.execute(
                "INSERT INTO faults(device_id,rule_id,status,evidence) VALUES (7,'R01','open','pre-existing fault')"
            )
        rejected = client.post("/api/evaluation/start", json={
            "device_id": 7, "expected_status": "UP"
        })
        self.assertEqual(rejected.status_code, 409)
        self.assertIn("existing active fault",rejected.get_json()["error"])
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute("DELETE FROM faults WHERE device_id=7 AND evidence='pre-existing fault'")

        stats = client.get("/api/stats").get_json()
        self.assertEqual((stats["TP"], stats["FP"], stats["TN"], stats["FN"]), (1, 1, 1, 2))
        self.assertEqual(stats["total_tests"], 5)
        self.assertEqual(stats["precision"], 50.0)
        self.assertEqual(stats["recall"], 33.33)
        self.assertEqual(stats["f1"], 40.0)
        self.assertEqual(stats["accuracy"], 40.0)
        self.assertEqual(stats["metrics_status"], "available")
        self.assertEqual(len(client.get("/api/evaluation/scenarios").get_json()), 5)
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute("UPDATE devices SET status='UP' WHERE device_id=8")
        cancelled_start = client.post("/api/evaluation/start", json={
            "device_id": 8, "expected_status": "DOWN"
        })
        self.assertEqual(cancelled_start.status_code, 201)
        cancelled_id = cancelled_start.get_json()["scenario_id"]
        scenario_ids.append(cancelled_id)
        cancelled = client.post(f"/api/evaluation/{cancelled_id}/cancel")
        self.assertEqual(cancelled.status_code, 200)
        self.assertIn("cancelled", cancelled.get_json()["message"].lower())
        with sqlite3.connect(DB_PATH) as conn:
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM test_results WHERE scenario_id=?", (cancelled_id,)
            ).fetchone()[0], 0)
        scenario_rows = client.get("/api/evaluation/scenarios").get_json()
        self.assertEqual(len(scenario_rows), 6)
        self.assertEqual(scenario_rows[0]["scenario_status"], "Cancelled")
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute("UPDATE devices SET is_active=0 WHERE device_id=9")
        inactive_start = client.post("/api/evaluation/start", json={
            "device_id": 9, "expected_status": "DOWN"
        })
        self.assertEqual(inactive_start.status_code, 409)
        self.assertIn("Reactivate", inactive_start.get_json()["error"])
        pdf = client.get("/api/report.pdf")
        self.assertEqual(pdf.status_code, 200)
        self.assertIn(b"Precision: 50.0%", pdf.data)
        self.assertIn(b"Recall: 33.3%", pdf.data)
        self.assertIn(b"F1 Score: 40.0%", pdf.data)
        self.assertIn(b"Confusion Matrix: TP 1 | FP 1 | TN 1 | FN 2", pdf.data)
        self.assertIn(b"VLAN SUMMARY", pdf.data)
        self.assertIn(b"CONFIGURED SERVICE CHECKS", pdf.data)
        with sqlite3.connect(DB_PATH) as conn:
            placeholders = ",".join("?" for _ in scenario_ids)
            conn.execute(
                f"DELETE FROM test_results WHERE scenario_id IN ({placeholders})",
                scenario_ids,
            )
            conn.execute(
                f"DELETE FROM test_scenarios WHERE scenario_id IN ({placeholders})",
                scenario_ids,
            )
            conn.execute(
                "DELETE FROM faults WHERE evidence='controlled evaluation fault'"
            )
            conn.execute(
                "DELETE FROM monitoring_logs WHERE message='controlled evaluation sample'"
            )
            conn.executemany(
                "UPDATE devices SET status=?,last_checked_at=?,is_active=? WHERE device_id=?",
                [(status,last_checked,active,device_id)
                 for device_id,(status,last_checked,active) in saved_device_states.items()],
            )

    def test_pdf_report_wraps_long_fault_evidence_without_truncation(self):
        client = app.test_client()
        with sqlite3.connect(DB_PATH) as conn:
            admin_exists = conn.execute(
                "SELECT 1 FROM users WHERE username='ciadmin'"
            ).fetchone()
        if not admin_exists:
            registered = client.post("/register", data={
                "username":"ciadmin","password":"StrongPass123!","role":"admin"
            })
            self.assertEqual(registered.status_code,302)
        self.assertEqual(client.post("/login", data={
            "username":"ciadmin","password":"StrongPass123!"
        }).status_code,302)

        evidence = "Evidence " + ("diagnostic detail " * 900) + "FINAL-EVIDENCE-MARKER"
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.execute(
                "INSERT INTO faults(device_id,rule_id,status,evidence) VALUES (3,'R01','open',?)",
                (evidence,),
            )
            fault_id = cursor.lastrowid
        try:
            response = client.get("/api/report.pdf")
            self.assertEqual(response.status_code,200)
            self.assertTrue(response.data.startswith(b"%PDF-1.4"))
            self.assertIn(b"Evidence diagnostic detail",response.data)
            self.assertIn(b"FINAL-EVIDENCE-MARKER",response.data)
            self.assertIn(b"Page 2 of",response.data)
            self.assertIn(b"/BaseFont /Helvetica-Bold",response.data)
            self.assertIn(b"/Title (College Network Monitoring Report)",response.data)
            self.assertIn(b"/Creator (College Network Monitoring System)",response.data)
            self.assertIn(b"EXECUTIVE SUMMARY",response.data)
            self.assertIn(b"Server-Installed Explainable Rule-Based Fault Diagnosis System for College Networks",response.data)
        finally:
            with sqlite3.connect(DB_PATH) as conn:
                conn.execute("DELETE FROM faults WHERE fault_id=?",(fault_id,))

    def test_relative_database_path_is_shared_by_app_and_monitor(self):
        env = os.environ.copy()
        env["DB_PATH"] = "relative-db-check.sqlite3"
        env["SECRET_KEY"] = "ci-relative-path-test-key"
        env["MONITOR_POLL_INTERVAL"] = "90"
        env["PYTHONPATH"] = str(ROOT)
        with tempfile.TemporaryDirectory(prefix="fyp-cwd-check-") as working_dir:
            result = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    "import app, monitor_db; "
                    "print(app.app.config['DATABASE']); print(monitor_db.DB)",
                ],
                cwd=working_dir,
                env=env,
                text=True,
                capture_output=True,
                timeout=30,
                check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        expected = str(ROOT / "relative-db-check.sqlite3")
        self.assertEqual(result.stdout.strip().splitlines()[-2:], [expected, expected])



    def test_pdf_report_period_filters_faults_evaluation_and_services(self):
        client = app.test_client()
        with sqlite3.connect(DB_PATH) as conn:
            admin_exists = conn.execute(
                "SELECT 1 FROM users WHERE username='ciadmin'"
            ).fetchone()
        if not admin_exists:
            registered = client.post("/register", data={
                "username":"ciadmin","password":"StrongPass123!","role":"admin"
            })
            self.assertEqual(registered.status_code,302)
        self.assertEqual(client.post("/login", data={
            "username":"ciadmin","password":"StrongPass123!"
        }).status_code,302)
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute(
                "INSERT INTO faults(device_id,rule_id,severity,status,detected_at,evidence) VALUES (3,'R01','Minor','open','2099-01-05 10:00:00','January active fault')"
            )
            conn.execute(
                "INSERT INTO faults(device_id,rule_id,severity,status,detected_at,evidence) VALUES (3,'R01','Minor','open','2099-02-05 10:00:00','February active fault')"
            )
            conn.execute(
                "INSERT INTO faults(device_id,rule_id,severity,status,detected_at,resolved_at,evidence) VALUES (3,'R01','Minor','resolved','2099-01-06 10:00:00','2099-01-06 11:00:00','January resolved fault')"
            )
            conn.execute(
                "INSERT INTO faults(device_id,rule_id,severity,status,detected_at,resolved_at,evidence) VALUES (3,'R01','Minor','resolved','2099-02-06 10:00:00','2099-02-06 11:00:00','February resolved fault')"
            )
            conn.execute(
                "INSERT INTO test_scenarios(scenario_name,fault_type) VALUES ('PDF January filter scenario','PC unavailable')"
            )
            scenario_id = conn.execute(
                "SELECT scenario_id FROM test_scenarios WHERE scenario_name='PDF January filter scenario'"
            ).fetchone()[0]
            conn.execute(
                "INSERT INTO test_results(scenario_id,run_number,ground_truth,outcome,tested_at) VALUES (?,1,'fault','TP','2099-01-08 10:00:00')",
                (scenario_id,),
            )
            conn.execute(
                "INSERT INTO test_results(scenario_id,run_number,ground_truth,outcome,tested_at) VALUES (?,2,'fault','FP','2099-02-08 10:00:00')",
                (scenario_id,),
            )
            conn.execute(
                "INSERT INTO service_checks(check_type,target,status,latency_ms,checked_at) VALUES ('HTTP','http://jan-only.test/health','UP',12,'2099-01-09 10:00:00')"
            )
            conn.execute(
                "INSERT INTO service_checks(check_type,target,status,latency_ms,checked_at) VALUES ('DNS','feb-only.test','DOWN',NULL,'2099-02-09 10:00:00')"
            )
        response = client.get("/api/report.pdf?start_date=2099-01-01&end_date=2099-01-31")
        self.assertEqual(response.status_code,200)
        self.assertIn(b"Active Faults: 1 | Resolved Faults: 1",response.data)
        self.assertIn(b"Completed Evaluation Tests: 1",response.data)
        self.assertIn(b"Confusion Matrix: TP 1 | FP 0 | TN 0 | FN 0",response.data)
        self.assertIn(b"http://jan-only.test/health",response.data)
        self.assertNotIn(b"feb-only.test",response.data)
        self.assertNotIn(b"February active fault",response.data)
        # Keep this shared smoke-test database clean for later tests.
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute("DELETE FROM service_checks WHERE target IN (?,?)",
                         ("http://jan-only.test/health","feb-only.test"))
            conn.execute("DELETE FROM test_results WHERE scenario_id=?", (scenario_id,))
            conn.execute("DELETE FROM test_scenarios WHERE scenario_id=?", (scenario_id,))
            conn.execute("DELETE FROM faults WHERE evidence IN (?,?,?,?)",
                         ("January active fault","February active fault",
                          "January resolved fault","February resolved fault"))


    def test_logs_pagination_and_vlan_status_filters_cover_8726_records(self):
        client = app.test_client()
        self.assertEqual(client.post("/login", data={
            "username": "ciadmin", "password": "StrongPass123!"
        }).status_code, 302)
        base_time = "2027-01-01 12:00:"
        with sqlite3.connect(DB_PATH) as conn:
            conn.executemany(
                """INSERT INTO monitoring_logs
                   (device_id,timestamp,ip_address,vlan_id,status,sent_count,received_count,
                    packet_loss_percent,latency_ms,message)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                [
                    (3, base_time + f"{i % 60:02d}", "192.168.10.11", 10,
                     "UP" if i % 2 == 0 else "DOWN", 5, 5 if i % 2 == 0 else 0,
                     0 if i % 2 == 0 else 100, 1.2345 if i % 2 == 0 else None,
                     "acceptance pagination test")
                    for i in range(8726)
                ],
            )
        try:
            first = client.get("/api/logs?page=1").get_json()
            last = client.get("/api/logs?page=137").get_json()
            self.assertEqual((first["total"], first["pages"], first["per_page"]), (8726, 137, 64))
            self.assertEqual(len(first["items"]), 64)
            self.assertEqual(len(last["items"]), 22)
            self.assertEqual(last["page"], 137)
            clamped = client.get("/api/logs?page=999").get_json()
            self.assertEqual(clamped["page"], 137)
            vlan = client.get("/api/logs?vlan=10").get_json()
            self.assertEqual(vlan["total"], 8726)
            offline = client.get("/api/logs?status=DOWN").get_json()
            self.assertEqual(offline["total"], 4363)
            combined = client.get("/api/logs?vlan=10&status=UP").get_json()
            self.assertEqual(combined["total"], 4363)
            self.assertEqual(combined["items"][0]["latency_ms"], 1.23)
            self.assertEqual(combined["items"][0]["packet_loss_percent"], 0.0)
            self.assertEqual(client.get("/api/logs?status=INVALID").status_code, 400)
            invalid_date = client.get("/api/logs?date=2027-13-40")
            self.assertEqual(invalid_date.status_code, 400)
            self.assertEqual(invalid_date.get_json()["error"], "Date filter must use YYYY-MM-DD format")
            self.assertEqual(client.get("/api/logs?date=2027-1-2").status_code,400)
        finally:
            with sqlite3.connect(DB_PATH) as conn:
                conn.execute("DELETE FROM monitoring_logs WHERE message='acceptance pagination test'")



    def test_fault_detail_includes_vlan_gateway_last_seen_and_recent_history(self):
        client = app.test_client()
        with sqlite3.connect(DB_PATH) as conn:
            admin_exists = conn.execute(
                "SELECT 1 FROM users WHERE username='ciadmin'"
            ).fetchone()
        if not admin_exists:
            self.assertEqual(client.post("/register", data={
                "username":"ciadmin","password":"StrongPass123!","role":"admin"
            }).status_code,302)
        self.assertEqual(client.post("/login", data={
            "username": "ciadmin", "password": "StrongPass123!"
        }).status_code, 302)
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute(
                "UPDATE devices SET last_checked_at='2027-01-01 12:02:00' WHERE device_id=5"
            )
            conn.execute(
                """INSERT INTO monitoring_logs
                   (device_id,timestamp,ip_address,vlan_id,status,sent_count,received_count,
                    packet_loss_percent,latency_ms,message)
                   VALUES (5,'2027-01-01 12:00:00','192.168.20.12',20,'UP',1,1,0,1.2,'last successful device check')"""
            )
            cursor = conn.execute(
                "INSERT INTO faults(device_id,rule_id,status,evidence) VALUES (5,'R01','open','detail evidence')"
            )
            fault_id = cursor.lastrowid
            conn.execute(
                """INSERT INTO monitoring_logs
                   (device_id,timestamp,ip_address,vlan_id,status,sent_count,received_count,
                    packet_loss_percent,latency_ms,message)
                   VALUES (1,'2027-01-01 12:01:00','192.168.20.1',20,'UP',1,1,0,1.1,'gateway check')"""
            )
            conn.execute(
                """INSERT INTO fault_history(device_id,severity,message,event_type,created_at)
                   VALUES (5,'Minor','PC fault detected','Fault Detected','2027-01-01 12:02:00')"""
            )
        try:
            response = client.get(f"/api/faults/{fault_id}")
            self.assertEqual(response.status_code, 200)
            detail = response.get_json()
            self.assertEqual(detail["vlan_id"], 20)
            self.assertEqual(detail["last_seen"], "2027-01-01 12:00:00")
            self.assertNotEqual(detail["last_seen"], detail["last_checked_at"])
            self.assertEqual(detail["gateway_ip"], "192.168.20.1")
            self.assertEqual(detail["gateway_status"], "Online")
            self.assertEqual(detail["recent_history"][0]["event_type"], "Fault Detected")
            page = client.get(f"/fault/{fault_id}")
            self.assertEqual(page.status_code, 200)
            self.assertIn(b"Recent Device History", page.data)
            self.assertIn(b"Gateway checks:", page.data)
            self.assertIn(b"192.168.20.1", page.data)
        finally:
            with sqlite3.connect(DB_PATH) as conn:
                conn.execute("DELETE FROM faults WHERE evidence='detail evidence'")
                conn.execute("DELETE FROM fault_history WHERE message='PC fault detected'")
                conn.execute("DELETE FROM monitoring_logs WHERE message IN ('gateway check','last successful device check')")
                conn.execute("UPDATE devices SET last_checked_at=NULL WHERE device_id=5")



    def test_csv_exports_the_five_configured_down_devices_as_offline(self):
        client = app.test_client()
        with sqlite3.connect(DB_PATH) as conn:
            exists = conn.execute(
                "SELECT 1 FROM users WHERE username='ciadmin'"
            ).fetchone()
        if not exists:
            self.assertEqual(client.post("/register", data={
                "username":"ciadmin","password":"StrongPass123!","role":"admin"
            }).status_code,302)
        self.assertEqual(client.post("/login", data={
            "username":"ciadmin","password":"StrongPass123!"
        }).status_code,302)
        down_ids = (3,4,7,9,10)
        marker = "2099-12-31 23:59:00"
        with sqlite3.connect(DB_PATH) as conn:
            original = conn.execute(
                "SELECT device_id,status,last_checked_at FROM devices"
            ).fetchall()
            conn.execute(
                "UPDATE devices SET status='UP',last_checked_at=? WHERE COALESCE(is_active,1)=1",
                (marker,),
            )
            conn.executemany(
                "UPDATE devices SET status='DOWN',last_checked_at=? WHERE device_id=?",
                [(marker, device_id) for device_id in down_ids],
            )
            down_targets = [
                (3,"192.168.10.11",10),(4,"192.168.10.12",10),
                (7,"192.168.20.13",20),(9,"192.168.30.11",30),
                (10,"192.168.30.12",30),
            ]
            conn.executemany(
                """INSERT INTO monitoring_logs
                   (device_id,timestamp,ip_address,vlan_id,status,sent_count,
                    received_count,packet_loss_percent,latency_ms,message)
                   VALUES (?, ?, ?, ?, 'DOWN', 5, 0, 100, NULL, 'CSV latest-poll test')""",
                [(device_id,marker,ip,vlan) for device_id,ip,vlan in down_targets],
            )
        try:
            response = client.get("/api/export.csv")
            self.assertEqual(response.status_code,200)
            rows = list(csv.DictReader(io.StringIO(response.get_data(as_text=True).lstrip("\ufeff"))))
            by_name = {row["Device Name"]:row for row in rows}
            expected = ("Admin-PC1","Admin-PC2","Lab-PC3","Library-PC1","Library-PC2")
            for name in expected:
                self.assertEqual(by_name[name]["Status"],"Offline")
                self.assertEqual(by_name[name]["Latency (ms)"],"")
                self.assertEqual(by_name[name]["Packet Loss (%)"],"100.0")
                self.assertEqual(by_name[name]["Last Checked"],marker)
            self.assertEqual(sum(row["Status"]=="Offline" for row in rows),5)
        finally:
            with sqlite3.connect(DB_PATH) as conn:
                conn.execute("DELETE FROM monitoring_logs WHERE timestamp=? AND message='CSV latest-poll test'",(marker,))
                for device_id,status,last_checked in original:
                    conn.execute(
                        "UPDATE devices SET status=?,last_checked_at=? WHERE device_id=?",
                        (status,last_checked,device_id),
                    )


    def test_pdf_report_includes_vector_availability_chart_from_real_log_rows(self):
        client = app.test_client()
        with sqlite3.connect(DB_PATH) as conn:
            admin_exists = conn.execute(
                "SELECT 1 FROM users WHERE username='ciadmin'"
            ).fetchone()
        if not admin_exists:
            self.assertEqual(client.post("/register", data={
                "username":"ciadmin","password":"StrongPass123!","role":"admin"
            }).status_code,302)
        self.assertEqual(client.post("/login", data={
            "username":"ciadmin","password":"StrongPass123!"
        }).status_code,302)

        sample_rows = [
            (3,"2098-01-01 10:00:00","192.168.10.11",10,"UP",5,5,0.0,2.1,"chart sample"),
            (4,"2098-01-01 10:00:00","192.168.10.12",10,"UP",5,5,0.0,2.2,"chart sample"),
            (3,"2098-01-01 10:01:00","192.168.10.11",10,"UP",5,5,0.0,2.0,"chart sample"),
            (4,"2098-01-01 10:01:00","192.168.10.12",10,"DOWN",5,0,100.0,None,"chart sample"),
        ]
        with sqlite3.connect(DB_PATH) as conn:
            conn.executemany(
                """INSERT INTO monitoring_logs
                   (device_id,timestamp,ip_address,vlan_id,status,sent_count,
                    received_count,packet_loss_percent,latency_ms,message)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                sample_rows,
            )
            conn.execute(
                """INSERT INTO metrics_hourly
                   (device_id,hour_start,device_sample_count,device_up_count,
                    device_sent_count,device_received_count,device_latency_samples,
                    device_latency_total_ms,device_packet_loss_samples,device_packet_loss_total)
                   VALUES (3,'2098-01-01 10:00:00',1,0,5,0,1,999,1,100)"""
            )
        try:
            response = client.get(
                "/api/report.pdf?start_date=2098-01-01&end_date=2098-01-01"
            )
            self.assertEqual(response.status_code,200)
            self.assertIn(b"COLLEGE NETWORK MONITORING AND FAULT DIAGNOSIS SYSTEM",response.data)
            self.assertIn(b"NETWORK MONITORING REPORT",response.data)
            self.assertIn(b"Generated:",response.data)
            self.assertIn(b"AVAILABILITY TREND",response.data)
            self.assertIn(b"Available samples: 2",response.data)
            self.assertIn(b"Availability (%) across recorded samples",response.data)
            self.assertIn(b"VLAN 10: PCs",response.data)
            self.assertIn(b"Infrastructure",response.data)
            self.assertIn(b"0.02 0.55 0.82 RG",response.data)
            self.assertIn(b"100%",response.data)
            self.assertIn(b"50%",response.data)
            # The detailed per-poll stream must win over a deliberately
            # conflicting hourly aggregate for the same selected period.
            self.assertIn(b"Availability: 75.0%",response.data)
            self.assertIn(b"Average Latency: 2.10 ms",response.data)
            self.assertIn(b"Packet Loss: 25.0%",response.data)
        finally:
            with sqlite3.connect(DB_PATH) as conn:
                conn.execute(
                    "DELETE FROM monitoring_logs WHERE message='chart sample' AND device_id IN (3,4)"
                )
                conn.execute(
                    "DELETE FROM metrics_hourly WHERE device_id=3 AND hour_start='2098-01-01 10:00:00'"
                )



    def test_pdf_contains_real_recorded_availability_trend(self):
        client = app.test_client()
        with client.session_transaction() as session:
            session["user_id"] = 999
            session["username"] = "pdf-chart-test"
            session["role"] = "admin"
        records = [
            (3, "2099-03-10 10:00:00", "192.168.10.11", 10, "UP", 5, 5, 0.0, 2.25, "PDF chart sample"),
            (3, "2099-03-10 10:02:00", "192.168.10.11", 10, "UP", 5, 5, 0.0, 2.50, "PDF chart sample"),
        ]
        with sqlite3.connect(DB_PATH) as conn:
            conn.executemany(
                "INSERT INTO monitoring_logs(device_id,timestamp,ip_address,vlan_id,status,sent_count,received_count,packet_loss_percent,latency_ms,message) VALUES (?,?,?,?,?,?,?,?,?,?)",
                records,
            )
        try:
            response = client.get("/api/report.pdf?start_date=2099-03-10&end_date=2099-03-10")
            self.assertEqual(response.status_code, 200)
            self.assertIn(b"AVAILABILITY TREND", response.data)
            self.assertIn(b"Available samples: 2", response.data)
            self.assertIn(b"Availability (%) across recorded samples", response.data)
        finally:
            with sqlite3.connect(DB_PATH) as conn:
                conn.execute("DELETE FROM monitoring_logs WHERE message='PDF chart sample'")



    def test_pdf_period_metrics_exclude_inactive_device_logs(self):
        client = app.test_client()
        with client.session_transaction() as session:
            session["user_id"] = 999
            session["username"] = "pdf-inactive-metrics-test"
            session["role"] = "admin"
        timestamp = "2098-03-10 12:00:00"
        marker = "PDF inactive-device metric regression"
        with sqlite3.connect(DB_PATH) as conn:
            previous_active = conn.execute(
                "SELECT is_active FROM devices WHERE device_id=4"
            ).fetchone()[0]
            conn.execute("UPDATE devices SET is_active=0 WHERE device_id=4")
            conn.executemany(
                """INSERT INTO monitoring_logs(
                    device_id,timestamp,ip_address,vlan_id,status,sent_count,
                    received_count,packet_loss_percent,latency_ms,message
                ) VALUES (?,?,?,?,?,?,?,?,?,?)""",
                [
                    (3,timestamp,"192.168.10.11",10,"UP",5,5,0.0,4.0,marker),
                    (4,timestamp,"192.168.10.12",10,"DOWN",5,0,100.0,None,marker),
                ],
            )
        try:
            response = client.get(
                "/api/report.pdf?start_date=2098-03-10&end_date=2098-03-10"
            )
            self.assertEqual(response.status_code,200)
            self.assertIn(b"Availability: 100.0%",response.data)
            self.assertIn(b"Packet Loss: 0.0%",response.data)
            self.assertIn(b"Average Latency: 4.00 ms",response.data)
        finally:
            with sqlite3.connect(DB_PATH) as conn:
                conn.execute(
                    "DELETE FROM monitoring_logs WHERE message=?",(marker,)
                )
                conn.execute(
                    "UPDATE devices SET is_active=? WHERE device_id=4",
                    (previous_active,),
                )

    def test_csv_export_neutralizes_spreadsheet_formula_cells(self):
        client = app.test_client()
        with client.session_transaction() as session:
            session["user_id"] = 999
            session["username"] = "csv-formula-test"
            session["role"] = "admin"
        device_name = '=HYPERLINK("https://example.invalid","Click")'
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute(
                """INSERT INTO devices(
                    device_id,device_name,ip_address,device_type,vlan_id,location,status,is_active
                ) VALUES (999,?,'192.168.10.99','pc',10,'CSV test','UNKNOWN',1)""",
                (device_name,),
            )
        try:
            response = client.get("/api/export.csv")
            self.assertEqual(response.status_code,200)
            csv_text = response.get_data(as_text=True).lstrip("\ufeff")
            rows = list(csv.DictReader(io.StringIO(csv_text)))
            exported = next(row["Device Name"] for row in rows if row["IP Address"]=="192.168.10.99")
            self.assertEqual(exported,"'"+device_name)
        finally:
            with sqlite3.connect(DB_PATH) as conn:
                conn.execute("DELETE FROM devices WHERE device_id=999")

    def test_current_health_metrics_match_across_overview_graph_csv_and_pdf(self):
        client = app.test_client()
        with client.session_transaction() as session:
            session["user_id"] = 999
            session["username"] = "consistency-test"
            session["role"] = "admin"
        online_devices = {1, 2, 3, 4, 5, 11}
        target_rows = [
            (1,"192.168.10.1",10),(1,"192.168.20.1",20),(1,"192.168.30.1",30),(1,"192.168.40.1",40),
            (2,"192.168.10.2",10),(2,"192.168.20.2",20),(2,"192.168.30.2",30),(2,"192.168.40.2",40),
            (3,"192.168.10.11",10),(4,"192.168.10.12",10),
            (5,"192.168.20.15",20),(6,"192.168.20.12",20),(7,"192.168.20.13",20),(8,"192.168.20.14",20),
            (9,"192.168.30.11",30),(10,"192.168.30.12",30),(11,"192.168.40.11",40),
        ]
        timestamp = datetime.utcnow().replace(second=0, microsecond=0).strftime("%Y-%m-%d %H:%M:%S")
        date_value = timestamp[:10]
        marker_text = "cross-surface consistency test"
        with sqlite3.connect(DB_PATH) as conn:
            original_states = conn.execute(
                "SELECT device_id,status,last_checked_at FROM devices"
            ).fetchall()
            for device_id, _, _ in original_states:
                status = "UP" if device_id in online_devices else "DOWN"
                conn.execute(
                    "UPDATE devices SET status=?,last_checked_at=? WHERE device_id=?",
                    (status,timestamp,device_id),
                )
            conn.executemany(
                "INSERT INTO monitoring_logs(device_id,timestamp,ip_address,vlan_id,status,sent_count,received_count,packet_loss_percent,latency_ms,message) VALUES (?,?,?,?,?,?,?,?,?,?)",
                [
                    (device_id,timestamp,ip,vlan,
                     "UP" if device_id in online_devices else "DOWN",
                     5,5 if device_id in online_devices else 0,
                     0.0 if device_id in online_devices else 100.0,
                     2.35 if device_id in online_devices else None,marker_text)
                    for device_id,ip,vlan in target_rows
                ],
            )
        try:
            overview = client.get("/api/overview").get_json()
            self.assertEqual((overview["online"],overview["offline"]), (6,5))
            self.assertEqual(overview["health"],54.5)
            self.assertEqual(overview["avg_latency"],2.35)

            graph = client.get("/api/graph?range=7d").get_json()
            point = next(item for item in graph["points"] if item["time"] == timestamp[:16] + ":00")
            self.assertEqual(point["availability"],54.5)
            self.assertEqual(point["latency"],2.35)
            self.assertEqual(point["packet_loss"],29.4)

            csv_response = client.get("/api/export.csv")
            rows = list(csv.DictReader(io.StringIO(csv_response.get_data(as_text=True).lstrip("\ufeff"))))
            statuses = [row["Status"] for row in rows]
            self.assertEqual(statuses.count("Online"),6)
            self.assertEqual(statuses.count("Offline"),5)

            pdf = client.get(f"/api/report.pdf?start_date={date_value}&end_date={date_value}")
            self.assertEqual(pdf.status_code,200)
            self.assertIn(b"Network Health: 6/11 devices online \\(54.5%\\)",pdf.data)
            self.assertIn(b"Availability: 54.5%",pdf.data)
            self.assertIn(b"Average Latency: 2.35 ms",pdf.data)
            self.assertIn(b"Packet Loss: 29.4%",pdf.data)
        finally:
            with sqlite3.connect(DB_PATH) as conn:
                conn.execute("DELETE FROM monitoring_logs WHERE message=?",(marker_text,))
                conn.executemany(
                    "UPDATE devices SET status=?,last_checked_at=? WHERE device_id=?",
                    [(status,last_checked,device_id) for device_id,status,last_checked in original_states],
                )

    def test_unknown_device_status_is_not_mapped_to_offline(self):
        client = app.test_client()
        with client.session_transaction() as session:
            session["user_id"] = 999
            session["username"] = "unknown-status-test"
            session["role"] = "admin"
        with sqlite3.connect(DB_PATH) as conn:
            original = conn.execute(
                "SELECT status,last_checked_at FROM devices WHERE device_id=1"
            ).fetchone()
            conn.execute(
                "UPDATE devices SET status='UNKNOWN',last_checked_at=NULL WHERE device_id=1"
            )
        try:
            response = client.get("/api/devices")
            self.assertEqual(response.status_code, 200)
            device = next(item for item in response.get_json() if item["id"] == 1)
            self.assertEqual(device["status"], "UNKNOWN")
            self.assertEqual(device["display_status"], "UNKNOWN")
            self.assertEqual(device["display_status_label"], "Unknown")
            self.assertEqual(device["status_label"], "Unknown")
        finally:
            with sqlite3.connect(DB_PATH) as conn:
                conn.execute(
                    "UPDATE devices SET status=?,last_checked_at=? WHERE device_id=1",
                    original,
                )
    def test_historical_pdf_distinguishes_current_inventory_from_period_metrics(self):
        client = app.test_client()
        with client.session_transaction() as session:
            session["user_id"] = 999
            session["username"] = "pdf-period-label-test"
            session["role"] = "admin"
        response = client.get("/api/report.pdf?start_date=2099-01-01&end_date=2099-01-31")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Current Network Health:", response.data)
        self.assertIn(b"Current Last Checked:", response.data)
        self.assertIn(b"CURRENT DEVICE INVENTORY", response.data)
        self.assertIn(b"CURRENT VLAN SUMMARY", response.data)
        self.assertIn(b"Report Period: 2099-01-01 to 2099-01-31", response.data)


    def test_admin_scan_endpoint_success_and_safe_failure_contract(self):
        client = app.test_client()
        with client.session_transaction() as session:
            session["user_id"] = 999
            session["username"] = "scan-contract-test"
            session["role"] = "admin"

        with patch.object(app_module.subprocess, "run") as run_mock:
            run_mock.return_value = subprocess.CompletedProcess(
                args=["monitor_db.py", "--once"], returncode=0,
                stdout="scan complete", stderr=""
            )
            response = client.post("/api/scan")
            self.assertEqual(response.status_code, 200)
            self.assertTrue(response.get_json()["success"])
            self.assertEqual(response.get_json()["message"],
                             "Scan completed. Device and configured service results have been refreshed.")
            args, kwargs = run_mock.call_args
            self.assertEqual(args[0][-1], "--once")
            self.assertEqual(kwargs["timeout"], 60)
            self.assertEqual(kwargs["env"]["DB_PATH"], app.config["DATABASE"])

            run_mock.return_value = subprocess.CompletedProcess(
                args=["monitor_db.py", "--once"], returncode=2,
                stdout="", stderr="private diagnostic detail"
            )
            response = client.post("/api/scan")
            self.assertEqual(response.status_code, 500)
            self.assertEqual(response.get_json(), {"error": "Scan failed, try again"})
            self.assertNotIn(b"private diagnostic detail", response.data)

            run_mock.side_effect = subprocess.TimeoutExpired(
                cmd=["monitor_db.py", "--once"], timeout=60
            )
            response = client.post("/api/scan")
            self.assertEqual(response.status_code, 504)
            self.assertEqual(response.get_json(), {"error": "Scan failed, try again"})

            run_mock.side_effect = OSError("private process detail")
            response = client.post("/api/scan")
            self.assertEqual(response.status_code, 500)
            self.assertEqual(response.get_json(), {"error": "Scan failed, try again"})
            self.assertNotIn(b"private process detail", response.data)


    def test_infrastructure_fault_details_use_the_affected_vlan_gateway(self):
        client = app.test_client()
        with sqlite3.connect(DB_PATH) as conn:
            admin_exists = conn.execute(
                "SELECT 1 FROM users WHERE username='ciadmin'"
            ).fetchone()
        if not admin_exists:
            self.assertEqual(client.post("/register", data={
                "username":"ciadmin","password":"StrongPass123!","role":"admin"
            }).status_code,302)
        self.assertEqual(client.post("/login", data={
            "username":"ciadmin","password":"StrongPass123!"
        }).status_code,302)
        with sqlite3.connect(DB_PATH) as conn:
            for vlan, status in ((10,"UP"),(20,"DOWN"),(30,"UP"),(40,"UP")):
                conn.execute(
                    """INSERT INTO monitoring_logs
                       (device_id,timestamp,ip_address,vlan_id,status,sent_count,received_count,
                        packet_loss_percent,latency_ms,message)
                       VALUES (1,?,?,?,?,?,?,?, ?,?)""",
                    (f"2027-01-02 01:0{vlan//10}:00",f"192.168.{vlan}.1",vlan,
                     status,1,1 if status=="UP" else 0,0 if status=="UP" else 100,
                     1.0 if status=="UP" else None,"gateway detail regression"),
                )
            r07_id = conn.execute(
                "INSERT INTO faults(device_id,rule_id,status,evidence) VALUES (2,'R07','open',?)",
                ("Core-switch 192.168.30.2 down while VLAN gateway is UP",),
            ).lastrowid
            r02_id = conn.execute(
                "INSERT INTO faults(device_id,rule_id,status,evidence) VALUES (1,'R02','open',?)",
                ("VLAN gateway(s) unreachable for 3 polls: 20",),
            ).lastrowid
        try:
            r07 = client.get(f"/api/faults/{r07_id}").get_json()
            self.assertEqual(r07["vlan_id"], 30)
            self.assertEqual(r07["ip_address"], "192.168.30.2")
            self.assertEqual(r07["vlan_label"], "VLAN 30")
            self.assertEqual(r07["gateway_ip"], "192.168.30.1")
            self.assertEqual(r07["gateway_status"], "Online")

            r02 = client.get(f"/api/faults/{r02_id}").get_json()
            self.assertEqual(r02["vlan_label"], "VLAN 20")
            self.assertEqual(r02["ip_address"], "192.168.20.1")
            self.assertEqual(r02["gateway_ip"], "192.168.20.1")
            self.assertEqual(r02["gateway_status"], "Offline")
            self.assertEqual(len(r02["gateway_details"]), 4)
            page = client.get(f"/fault/{r07_id}")
            self.assertEqual(page.status_code, 200)
            self.assertIn(b"VLAN 30", page.data)
            self.assertIn(b"192.168.30.1", page.data)
        finally:
            with sqlite3.connect(DB_PATH) as conn:
                conn.execute("DELETE FROM faults WHERE evidence IN (?,?)", (
                    "Core-switch 192.168.30.2 down while VLAN gateway is UP",
                    "VLAN gateway(s) unreachable for 3 polls: 20",
                ))
                conn.execute("DELETE FROM monitoring_logs WHERE message='gateway detail regression'")


if __name__ == "__main__":
    unittest.main()
