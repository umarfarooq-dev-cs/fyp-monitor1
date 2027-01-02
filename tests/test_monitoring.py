"""Unit tests for ICMP parsing and bounded concurrent probe behavior."""
import unittest
from unittest.mock import patch
from subprocess import CompletedProcess

import monitor_db


class PingProbeTests(unittest.TestCase):
    def test_cross_vlan_probe_measures_both_configured_targets(self):
        with patch(
            "monitor_db.ping_ip",
            side_effect=[(1, 12.5, 0.0), (1, 4.0, 0.0)],
        ) as ping:
            result = monitor_db.probe_cross_vlan(
                " 192.168.10.11 ", "192.168.40.2"
            )

        self.assertEqual(
            result,
            {
                "reachable": True,
                "inter_latency": 12.5,
                "intra_latency": 4.0,
            },
        )
        self.assertEqual(
            ping.call_args_list,
            [
                unittest.mock.call("192.168.10.11"),
                unittest.mock.call("192.168.40.2"),
            ],
        )

    def test_cross_vlan_probe_preserves_failed_probe_and_missing_latency(self):
        with patch(
            "monitor_db.ping_ip",
            side_effect=[(0, None, 100.0), (1, 3.5, 0.0)],
        ):
            result = monitor_db.probe_cross_vlan(
                "192.168.10.11", "192.168.40.2"
            )

        self.assertEqual(
            result,
            {
                "reachable": False,
                "inter_latency": None,
                "intra_latency": 3.5,
            },
        )

    def test_ping_uses_ten_packet_profile_for_r05_measurement(self):
        output = (
            "64 bytes from 192.0.2.10: icmp_seq=1 ttl=64 time=10.0 ms\n"
            "10 packets transmitted, 10 received, 0% packet loss"
        )
        with patch("monitor_db.platform.system", return_value="Linux"), patch(
            "monitor_db.subprocess.run",
            return_value=CompletedProcess(
                args=["ping"], returncode=0, stdout=output, stderr=""
            ),
        ) as run:
            up, latency, loss = monitor_db.ping_ip("192.0.2.10")

        self.assertEqual((up, latency, loss), (1, 10.0, 0.0))
        command = run.call_args.args[0]
        self.assertEqual(command[command.index("-c") + 1], "10")
        self.assertEqual(run.call_args.kwargs["timeout"], 13)

    def test_ping_details_uses_ten_packet_profile_for_r05_measurement(self):
        output = (
            "10 packets transmitted, 10 received, 0% packet loss\\n"
            "rtt min/avg/max/mdev = 9.0/11.0/13.0/1.0 ms"
        )
        with patch("monitor_db.platform.system", return_value="Linux"), patch(
            "monitor_db.subprocess.run",
            return_value=CompletedProcess(
                args=["ping"], returncode=0, stdout=output, stderr=""
            ),
        ):
            result = monitor_db.ping_ip_details("192.0.2.10")

        self.assertEqual(result, (1, 11.0, 0.0, 10, 10))

    def test_ping_details_measures_ten_percent_partial_loss(self):
        output = "10 packets transmitted, 9 received, 10% packet loss"
        with patch("monitor_db.platform.system", return_value="Linux"), patch(
            "monitor_db.subprocess.run",
            return_value=CompletedProcess(args=["ping"], returncode=0, stdout=output, stderr=""),
        ) as run:
            result = monitor_db.ping_ip_details("192.0.2.10")

        self.assertEqual(result, (1, None, 10.0, 10, 9))
        command = run.call_args.args[0]
        self.assertEqual(command[command.index("-c") + 1], "10")

    def test_ping_details_reports_requested_count_when_probe_command_fails(self):
        from subprocess import TimeoutExpired

        with patch("monitor_db.platform.system", return_value="Linux"), patch(
            "monitor_db.subprocess.run", side_effect=TimeoutExpired("ping", 5)
        ):
            result = monitor_db.ping_ip_details("192.0.2.10", count=2)

        self.assertEqual(result, (0, None, 100.0, 2, 0))

    def test_hourly_average_uses_successful_latency_samples_only(self):
        import sqlite3
        from pathlib import Path

        connection = sqlite3.connect(":memory:")
        schema = Path(__file__).resolve().parents[1] / "schema-1.sql"
        connection.executescript(schema.read_text(encoding="utf-8"))
        connection.execute(
            "INSERT INTO devices(device_id,device_name,ip_address,device_type,vlan_id,status) "
            "VALUES (1,'Test-PC','192.0.2.10','pc',10,'UP')"
        )
        cursor = connection.cursor()
        monitor_db.hourly(cursor, 1, True, 10.0, 0.0)
        monitor_db.hourly(cursor, 1, False, None, 100.0)
        monitor_db.hourly(cursor, 1, True, 20.0, 0.0)
        average = connection.execute(
            "SELECT avg_latency_ms FROM metrics_hourly WHERE device_id=1"
        ).fetchone()[0]
        self.assertAlmostEqual(average, 15.0, places=2)
        loss_total, loss_samples, sent, received = connection.execute(
            "SELECT packet_loss_total,packet_loss_samples,sent_count,received_count "
            "FROM metrics_hourly WHERE device_id=1"
        ).fetchone()
        self.assertAlmostEqual((sent - received) * 100.0 / sent, 100.0 / 3.0, places=2)
        self.assertEqual((loss_samples, sent, received), (3, 30, 20))
        self.assertEqual(loss_total, 100.0)
        device_samples, device_up, device_down, device_latency_total, device_latency_samples, device_sent, device_received = connection.execute(
            "SELECT device_sample_count,device_up_count,device_down_count,"
            "device_latency_total_ms,device_latency_samples,device_sent_count,device_received_count "
            "FROM metrics_hourly WHERE device_id=1"
        ).fetchone()
        self.assertEqual((device_samples, device_up, device_down), (3, 2, 1))
        self.assertEqual((device_latency_total, device_latency_samples), (30.0, 2))
        self.assertEqual((device_sent, device_received), (30, 20))
        connection.close()

    def test_snmp_telemetry_is_merged_with_current_successful_vlan_latency(self):
        results = [
            ("SNMP_INTERFACE", "GigabitEthernet0/1", "UP", 4.0, "INTERFACE_STATE=DOWN"),
            ("SNMP_PORT_VLAN", "192.168.10.11", "UP", 5.0, "PORT_VLAN=20"),
            ("SNMP_BROADCAST", "10", "UP", 6.0, "BROADCAST_PERCENT=62.5"),
            ("SNMP_INTERFACE", "GigabitEthernet0/2", "ERROR", 0, "bad OID"),
        ]
        samples = [
            {"vlan": 10, "up": True, "latency": 210.0},
            {"vlan": 10, "up": True, "latency": 230.0},
            {"vlan": 10, "up": True, "latency": 250.0},
            {"vlan": 10, "up": True, "latency": 270.0},
            {"vlan": 20, "up": True, "latency": 15.0},
        ]
        interfaces, ports, broadcast = monitor_db.merge_snmp_telemetry(
            results, samples,
            {"existing-interface": "UP"},
            {"192.168.20.10": 20},
            {"30": {"percent": 5.0, "latency_ms": 12.0}},
        )
        self.assertEqual(interfaces, {
            "existing-interface": "UP",
            "GigabitEthernet0/1": "DOWN",
        })
        self.assertEqual(ports, {
            "192.168.20.10": 20,
            "192.168.10.11": 20,
        })
        self.assertEqual(broadcast["10"], {"percent": 62.5, "latency_ms": 210.0})
        self.assertEqual(broadcast["30"], {"percent": 5.0, "latency_ms": 12.0})

    def test_snmp_broadcast_without_successful_vlan_latency_is_not_fabricated(self):
        results = [("SNMP_BROADCAST", "20", "UP", 5.0, "BROADCAST_PERCENT=70")]
        samples = [{"vlan": 20, "up": False, "latency": None}]
        _, _, broadcast = monitor_db.merge_snmp_telemetry(results, samples)
        self.assertEqual(broadcast, {})

    def test_network_arp_observation_file_is_validated_and_merged(self):
        import json
        import tempfile
        from pathlib import Path

        observations = {
            "192.168.10.11": ["00:11:22:33:44:55", "00-11-22-33-44-66"],
            "not-an-ip": ["00:11:22:33:44:77"],
            "192.168.10.12": ["invalid-mac"],
        }
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "arp.json"
            source.write_text(json.dumps(observations), encoding="utf-8")
            with patch.dict("monitor_db.os.environ", {"ARP_OBSERVATIONS_FILE": str(source)}), patch(
                "monitor_db.subprocess.run",
                return_value=CompletedProcess(args=["arp"], returncode=0, stdout="", stderr=""),
            ):
                result = monitor_db.get_arp_entries()

        self.assertEqual(result, {
            "192.168.10.11": ["00:11:22:33:44:55", "00:11:22:33:44:66"]
        })

    def test_dhcp_client_observation_file_validates_client_and_assigned_ips(self):
        import json
        import tempfile
        from pathlib import Path

        observations = {
            "192.168.10.11": "169.254.10.20",
            "192.168.10.12": "192.168.10.120",
            "invalid-client": "192.168.10.121",
            "192.168.10.13": "not-an-ip",
        }
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "leases.json"
            source.write_text(json.dumps(observations), encoding="utf-8")
            with patch.dict("monitor_db.os.environ", {"DHCP_CLIENT_OBSERVATIONS_FILE": str(source)}):
                result = monitor_db.get_client_ip_observations()

        self.assertEqual(result, {
            "192.168.10.11": "169.254.10.20",
            "192.168.10.12": "192.168.10.120",
        })

    def test_configured_cross_vlan_probe_uses_three_value_ping_results(self):
        with patch(
            "monitor_db.ping_ip",
            side_effect=[(1, 15.0, 0.0), (1, 230.0, 0.0)],
        ) as ping:
            result = monitor_db.probe_cross_vlan(
                "192.0.2.20", "192.0.2.10"
            )

        self.assertEqual(result, {
            "reachable": True,
            "inter_latency": 15.0,
            "intra_latency": 230.0,
        })
        self.assertEqual(ping.call_count, 2)

    def test_ping_many_deduplicates_targets_and_returns_each_result(self):
        def fake_ping(ip):
            return (1, 2.0, 0.0) if ip.endswith(".1") else (0, None, 100.0)

        with patch("monitor_db.ping_ip", side_effect=fake_ping) as ping:
            results = monitor_db.ping_many(
                ["192.0.2.1", "192.0.2.2", "192.0.2.1"]
            )

        self.assertEqual(ping.call_count, 2)
        self.assertEqual(results["192.0.2.1"], (1, 2.0, 0.0))
        self.assertEqual(results["192.0.2.2"], (0, None, 100.0))



    def test_missing_ping_executable_is_not_reported_as_network_outage(self):
        with patch("monitor_db.platform.system", return_value="Linux"), patch(
            "monitor_db.subprocess.run", side_effect=FileNotFoundError("ping")
        ):
            with self.assertRaisesRegex(RuntimeError, "system ping utility"):
                monitor_db.ping_ip_details("192.0.2.10")


class ProposalRuleMigrationTests(unittest.TestCase):
    def test_existing_database_r10_metadata_migrates_without_losing_faults(self):
        import sqlite3

        connection = sqlite3.connect(":memory:")
        connection.execute("PRAGMA foreign_keys=ON")
        connection.executescript("""
            CREATE TABLE rules (
                rule_id TEXT PRIMARY KEY,
                rule_name VARCHAR(100) NOT NULL,
                predicate TEXT NOT NULL,
                time_window_seconds INTEGER DEFAULT 60,
                persistence_count INTEGER DEFAULT 3,
                severity VARCHAR(10) CHECK(severity IN ('Critical','Major','Warning','Minor','Info')),
                category VARCHAR(30) CHECK(category IN ('Connectivity','Routing','Performance','Correlation','Switching','Service','VLAN status','Stability','Addressing','Configuration','Security')),
                probable_cause TEXT NOT NULL,
                recommended_action TEXT NOT NULL,
                verification_step TEXT NOT NULL,
                enabled INTEGER DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE faults (
                fault_id INTEGER PRIMARY KEY,
                rule_id TEXT NOT NULL REFERENCES rules(rule_id),
                evidence TEXT
            );
        """)
        connection.execute(
            "INSERT INTO rules(rule_id,rule_name,predicate,severity,category,probable_cause,recommended_action,verification_step) VALUES ('R10','Device Recovered','old','Info','Connectivity','old','old','old')"
        )
        connection.execute("INSERT INTO faults(fault_id,rule_id,evidence) VALUES (1,'R10','existing incident')")
        connection.commit()

        monitor_db._ensure_proposal_r10_metadata(connection.cursor())
        connection.commit()

        row = connection.execute(
            "SELECT rule_name,persistence_count,severity,category FROM rules WHERE rule_id='R10'"
        ).fetchone()
        fault = connection.execute(
            "SELECT rule_id,evidence FROM faults WHERE fault_id=1"
        ).fetchone()
        violations = connection.execute("PRAGMA foreign_key_check").fetchall()
        self.assertEqual(row, ("Admin VLAN Isolation", 3, "Minor", "Isolation"))
        self.assertEqual(fault, ("R10", "existing incident"))
        self.assertEqual(violations, [])
        connection.close()


class AdditionalServiceRuleMigrationTests(unittest.TestCase):
    def test_rules_migrate_idempotently_into_existing_database(self):
        import sqlite3
        from pathlib import Path
        connection=sqlite3.connect(':memory:')
        connection.executescript((Path(__file__).resolve().parents[1]/'schema-1.sql').read_text(encoding='utf-8'))
        cursor=connection.cursor()
        monitor_db._ensure_additional_service_rules(cursor)
        monitor_db._ensure_additional_service_rules(cursor)
        rows=connection.execute(
            "SELECT rule_id,rule_name,persistence_count FROM rules WHERE rule_id IN ('R26','R27','R28') ORDER BY rule_id"
        ).fetchall()
        self.assertEqual(rows,[
            ('R26','HTTPS Service Down',2),
            ('R27','TCP Application Service Down',2),
            ('R28','SNMP Agent Unavailable',2),
        ])
        self.assertEqual(connection.execute("SELECT COUNT(*) FROM rules").fetchone()[0],3)
        connection.close()


class DeviceConfirmationStateTests(unittest.TestCase):
    def test_single_pc_is_confirming_until_three_consecutive_failed_polls(self):
        sample = {'device_id':7,'ip':'192.168.20.13','up':False}
        for streak in (1,2):
            state = {'7:192.168.20.13':{'down_count':streak}}
            self.assertEqual(monitor_db.derive_device_status([sample],state),'CONFIRMING')
        state = {'7:192.168.20.13':{'down_count':3}}
        self.assertEqual(monitor_db.derive_device_status([sample],state),'DOWN')

    def test_successful_poll_restores_online_state(self):
        samples = [{'device_id':7,'ip':'192.168.20.13','up':True}]
        state = {'7:192.168.20.13':{'down_count':0}}
        self.assertEqual(monitor_db.derive_device_status(samples,state),'UP')

    def test_partial_infrastructure_interface_failure_is_degraded(self):
        samples = [
            {'device_id':2,'ip':'192.168.10.2','up':True},
            {'device_id':2,'ip':'192.168.20.2','up':False},
            {'device_id':2,'ip':'192.168.30.2','up':True},
            {'device_id':2,'ip':'192.168.40.2','up':True},
        ]
        state = {'2:192.168.20.2':{'down_count':3}}
        self.assertEqual(monitor_db.derive_device_status(samples,state),'DEGRADED')

    def test_all_infrastructure_targets_down_for_three_polls_is_offline(self):
        ips = ('192.168.10.2','192.168.20.2','192.168.30.2','192.168.40.2')
        samples = [{'device_id':2,'ip':ip,'up':False} for ip in ips]
        state = {'2:'+ip:{'down_count':3} for ip in ips}
        self.assertEqual(monitor_db.derive_device_status(samples,state),'DOWN')


class ExampleConfigurationTests(unittest.TestCase):
    def test_unverified_cross_vlan_probes_are_disabled_by_default(self):
        from pathlib import Path
        example = (Path(__file__).resolve().parents[1] / ".env.example").read_text(encoding="utf-8")
        self.assertRegex(example, r"(?m)^INTER_VLAN_PROBE=\s*$")
        self.assertRegex(example, r"(?m)^INTRA_VLAN_PROBE=\s*$")

    def test_example_secret_key_is_blank_until_generated(self):
        from pathlib import Path
        example = (Path(__file__).resolve().parents[1] / ".env.example").read_text(encoding="utf-8")
        self.assertRegex(example, r"(?m)^SECRET_KEY=\s*$")


class InsertDatabasePathTests(unittest.TestCase):
    def test_relative_db_path_is_resolved_from_project_directory(self):
        import os
        import tempfile
        from insert import resolve_db_path
        with tempfile.TemporaryDirectory() as base_dir:
            expected = os.path.abspath(os.path.join(base_dir, "instance", "network_monitor.db"))
            self.assertEqual(resolve_db_path(base_dir, "instance/network_monitor.db"), expected)

    def test_absolute_db_path_is_preserved(self):
        import os
        import tempfile
        from insert import resolve_db_path
        with tempfile.TemporaryDirectory() as base_dir:
            with tempfile.TemporaryDirectory() as database_dir:
                expected = os.path.join(database_dir, "network_monitor.db")
                self.assertEqual(resolve_db_path(base_dir, expected), expected)

    def test_topology_seeder_preserves_custom_inventory_devices(self):
        import sqlite3
        import tempfile
        from pathlib import Path
        import insert
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = str(Path(temp_dir) / "test.db")
            schema = (Path(__file__).resolve().parents[1] / "schema-1.sql").read_text(encoding="utf-8")
            with sqlite3.connect(db_path) as conn:
                conn.executescript(schema)
                conn.execute(
                    """INSERT INTO devices
                       (device_id,device_name,ip_address,device_type,vlan_id,location,status)
                       VALUES (12,'Custom-Lab-PC','192.168.50.10','pc',50,'Custom Lab','UNKNOWN')"""
                )
            with patch.object(insert, "DB_PATH", db_path):
                insert.main()
            with sqlite3.connect(db_path) as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0], 12)
                self.assertEqual(conn.execute(
                    "SELECT device_name FROM devices WHERE device_id=12"
                ).fetchone()[0], "Custom-Lab-PC")
                self.assertEqual(conn.execute(
                    "SELECT COUNT(*) FROM devices WHERE device_id BETWEEN 1 AND 11"
                ).fetchone()[0], 11)

    def test_rule_seed_rerun_preserves_fault_foreign_key_references(self):
        import sqlite3
        from pathlib import Path
        root = Path(__file__).resolve().parents[1]
        connection = sqlite3.connect(":memory:")
        connection.execute("PRAGMA foreign_keys=ON")
        connection.executescript((root / "schema-1.sql").read_text(encoding="utf-8"))
        connection.execute(
            """INSERT INTO devices
               (device_id,device_name,ip_address,device_type,vlan_id,status)
               VALUES (1,'Main-Router','192.168.10.1','router',10,'UNKNOWN')"""
        )
        seed = (root / "seed-rules.sql").read_text(encoding="utf-8")
        connection.executescript(seed)
        connection.execute(
            "INSERT INTO faults(device_id,rule_id,status,evidence) VALUES (1,'R01','open','seed rerun regression')"
        )
        connection.executescript(seed)
        self.assertEqual(
            connection.execute(
                "SELECT COUNT(*) FROM faults WHERE evidence='seed rerun regression'"
            ).fetchone()[0],
            1,
        )
        connection.close()

if __name__ == "__main__":
    unittest.main()
