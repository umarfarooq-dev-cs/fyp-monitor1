"""Unit tests for the read-only configurable SNMP telemetry collector."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import telemetry_collector as collector


class TelemetryCollectorTests(unittest.TestCase):
    def test_parse_walk_joins_numeric_oid_rows_by_index(self):
        output = (
            ".1.3.6.1.2.1.4.22.1.3.1.192.168.10.11 = IpAddress: 192.168.10.11\n"
            ".1.3.6.1.2.1.4.22.1.3.1.192.168.10.12 = IpAddress: 192.168.10.12\n"
        )
        rows = collector._parse_walk_output(output, "1.3.6.1.2.1.4.22.1.3")
        self.assertEqual(rows["1.192.168.10.11"][1], "192.168.10.11")
        self.assertEqual(len(rows), 2)

    def test_mac_parser_accepts_hex_string_and_rejects_empty(self):
        self.assertEqual(
            collector._extract_mac("Hex-STRING: 00 11 22 33 44 55"),
            "00:11:22:33:44:55",
        )
        with self.assertRaises(ValueError):
            collector._extract_mac("00 00 00 00 00 00")
        with self.assertRaises(ValueError):
            collector._extract_mac("01 00 5e 00 00 01")

    def test_collector_joins_arp_and_dhcp_tables(self):
        env = {
            "SNMP_COMMUNITY": "lab-read-only",
            "SNMP_ARP_TABLE_CHECKS": "Core@192.168.10.2@1.3.6.1.2.1.4.22.1.3@1.3.6.1.2.1.4.22.1.2",
            "SNMP_DHCP_LEASE_CHECKS": "DHCP@192.168.40.11@1.3.6.1.4.1.9.9.1.1@1.3.6.1.4.1.9.9.1.2",
        }
        def fake_run(command, **kwargs):
            oid = command[-1]
            host = command[-2]
            if host == "192.168.10.2" and oid.endswith(".3"):
                body = ".1.3.6.1.2.1.4.22.1.3.1.192.168.10.11 = IpAddress: 192.168.10.11\n"
            elif host == "192.168.10.2" and oid.endswith(".2"):
                body = ".1.3.6.1.2.1.4.22.1.2.1.192.168.10.11 = Hex-STRING: 00 11 22 33 44 55\n"
            elif oid.endswith(".1.1"):
                body = oid + ".7 = IpAddress: 192.168.10.11\n"
            else:
                body = oid + ".7 = IpAddress: 169.254.10.11\n"
            return SimpleNamespace(returncode=0, stdout=body, stderr="")
        arp, dhcp, errors = collector.collect_from_environment(
            env, runner=fake_run, which=lambda _: "/usr/bin/snmpwalk"
        )
        self.assertEqual(arp, {"192.168.10.11": ["00:11:22:33:44:55"]})
        self.assertEqual(dhcp, {"192.168.10.11": "169.254.10.11"})
        self.assertEqual(errors, [])

    def test_ambiguous_dhcp_lease_is_omitted(self):
        env = {
            "SNMP_COMMUNITY": "lab-read-only",
            "SNMP_DHCP_LEASE_CHECKS": "DHCP@192.168.40.11@1.3.6.1.4.1.1@1.3.6.1.4.1.2",
        }
        def fake_run(command, **kwargs):
            oid = command[-1]
            if oid.endswith(".1"):
                return SimpleNamespace(returncode=0, stdout=oid + ".1 = IpAddress: 192.168.10.11\n" + oid + ".2 = IpAddress: 192.168.10.11\n", stderr="")
            return SimpleNamespace(returncode=0, stdout=oid + ".1 = IpAddress: 192.168.10.100\n" + oid + ".2 = IpAddress: 192.168.10.120\n", stderr="")
        arp, dhcp, errors = collector.collect_from_environment(
            env, runner=fake_run, which=lambda _: "/usr/bin/snmpwalk"
        )
        self.assertEqual(dhcp, {})
        self.assertEqual(errors, [])

    def test_collector_rejects_default_community_and_bad_spec(self):
        with self.assertRaises(ValueError):
            collector.collect_from_environment(
                {"SNMP_COMMUNITY": "public", "SNMP_ARP_TABLE_CHECKS": "Core@192.168.10.2@1.3.6.1.2.1.1@1.3.6.1.2.1.2"},
                which=lambda _: "/usr/bin/snmpwalk",
            )
        with self.assertRaises(ValueError):
            collector._parse_specs("bad-entry", 4)
        with self.assertRaises(ValueError):
            collector._parse_specs("External@8.8.8.8@1.3.6.1.2.1.1@1.3.6.1.2.1.2", 4)

    def test_atomic_json_write_replaces_complete_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = str(Path(folder) / "observations.json")
            collector.write_json_atomic(path, {"192.168.10.11": ["00:11:22:33:44:55"]})
            self.assertEqual(
                json.loads(Path(path).read_text(encoding="utf-8")),
                {"192.168.10.11": ["00:11:22:33:44:55"]},
            )
            self.assertEqual(os.stat(path).st_mode & 0o077, 0)

    def test_refresh_without_configuration_is_a_noop(self):
        summary = collector.refresh_configured_telemetry(
            {}, runner=lambda *args, **kwargs: self.fail("no SNMP command should run"),
            which=lambda _: None,
        )
        self.assertEqual(summary, {"arp_ips": 0, "dhcp_leases": 0, "errors": []})

    def test_refresh_writes_configured_arp_observations(self):
        with tempfile.TemporaryDirectory() as folder:
            output_path = str(Path(folder) / "arp.json")
            env = {
                "SNMP_COMMUNITY": "lab-read-only",
                "SNMP_ARP_TABLE_CHECKS": "Core@192.168.10.2@1.3.6.1.2.1.4.22.1.3@1.3.6.1.2.1.4.22.1.2",
                "ARP_OBSERVATIONS_FILE": output_path,
            }
            def fake_run(command, **kwargs):
                oid = command[-1]
                if oid.endswith(".3"):
                    body = ".1.3.6.1.2.1.4.22.1.3.1.192.168.10.11 = IpAddress: 192.168.10.11\\n"
                else:
                    body = ".1.3.6.1.2.1.4.22.1.2.1.192.168.10.11 = Hex-STRING: 00 11 22 33 44 55\\n"
                return SimpleNamespace(returncode=0, stdout=body, stderr="")
            summary = collector.refresh_configured_telemetry(
                env, runner=fake_run, which=lambda _: "/usr/bin/snmpwalk"
            )
            self.assertEqual(summary["arp_ips"], 1)
            self.assertEqual(
                json.loads(Path(output_path).read_text(encoding="utf-8")),
                {"192.168.10.11": ["00:11:22:33:44:55"]},
            )

    def test_failed_refresh_clears_previous_observations(self):
        with tempfile.TemporaryDirectory() as folder:
            output_path = str(Path(folder) / "arp.json")
            Path(output_path).write_text(
                json.dumps({"192.168.10.11": ["00:11:22:33:44:55"]}),
                encoding="utf-8",
            )
            env = {
                "SNMP_COMMUNITY": "public",
                "SNMP_ARP_TABLE_CHECKS": "Core@192.168.10.2@1.3.6.1.2.1.1@1.3.6.1.2.1.2",
                "ARP_OBSERVATIONS_FILE": output_path,
            }
            with self.assertRaises(ValueError):
                collector.refresh_configured_telemetry(env, which=lambda _: "/usr/bin/snmpwalk")
            self.assertEqual(json.loads(Path(output_path).read_text(encoding="utf-8")), {})

    def test_missing_walk_utility_is_a_configuration_error(self):
        with self.assertRaises(ValueError):
            collector.collect_from_environment(
                {"SNMP_COMMUNITY": "lab-read-only", "SNMP_ARP_TABLE_CHECKS": "Core@192.168.10.2@1.3.6.1.2.1.1@1.3.6.1.2.1.2"},
                which=lambda _: None,
            )


if __name__ == "__main__":
    unittest.main()
