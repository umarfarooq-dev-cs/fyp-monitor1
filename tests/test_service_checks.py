"""Offline unit tests for explicitly configured service checks."""
import importlib
import os
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

import service_checks


class ServiceCheckTests(unittest.TestCase):
    def test_unconfigured_dns_and_dhcp_are_skipped_without_false_failures(self):
        with patch.dict(os.environ, {}, clear=True):
            results = service_checks.run_configured_checks()

        self.assertEqual(results, [])
        self.assertFalse(any(item[0] in ("DNS", "DHCP") for item in results))

    def test_tcp_check_records_success(self):
        with patch.dict(os.environ, {"TCP_CHECKS": "Web@192.0.2.10:8080"}, clear=True):
            with patch("service_checks.socket.create_connection") as connect:
                results = service_checks.run_configured_checks()
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0][0:3], ("TCP", "192.0.2.10:8080", "UP"))
        connect.assert_called_once()

    def test_http_server_error_is_down(self):
        error = HTTPError("http://192.0.2.20/health", 503, "Unavailable", {}, None)
        with patch.dict(os.environ, {"HTTP_CHECKS": "http://192.0.2.20/health"}, clear=True):
            with patch("service_checks.urllib.request.urlopen", side_effect=error):
                results = service_checks.run_configured_checks()
        self.assertEqual(results[0][0:3], ("HTTP", "http://192.0.2.20/health", "DOWN"))
        self.assertIn("503", results[0][4])

    def test_dns_check_uses_configured_server_and_name(self):
        with patch.dict(os.environ, {
            "DNS_SERVER": "192.0.2.53",
            "DNS_QUERY_NAME": "lab.example.test",
        }, clear=True):
            with patch("service_checks._dns_query", return_value="DNS response received") as query:
                results = service_checks.run_configured_checks()
        query.assert_called_once_with("192.0.2.53", "lab.example.test")
        self.assertEqual(results[0][0:3], ("DNS", "192.0.2.53 -> lab.example.test", "UP"))

    def test_dhcp_missing_optional_utility_is_reported(self):
        with patch.dict(os.environ, {"DHCP_SERVER": "192.0.2.54"}, clear=True):
            with patch("service_checks.shutil.which", return_value=None):
                results = service_checks.run_configured_checks()
        self.assertEqual(results[0][0:3], ("DHCP", "192.0.2.54", "ERROR"))
        self.assertIn("dhcping", results[0][4])

    def test_dhcp_uses_inform_packet_with_validated_client_identity(self):
        config = {
            "DHCP_SERVER": "192.0.2.54",
            "DHCP_CLIENT_IP": "192.0.2.55",
            "DHCP_CLIENT_MAC": "02:00:00:00:00:01",
        }
        with patch.dict(os.environ, config, clear=True):
            with patch("service_checks.shutil.which", return_value="/usr/sbin/dhcping"):
                with patch("service_checks._run_external", return_value="DHCPINFORM response received") as run:
                    results = service_checks.run_configured_checks()
        run.assert_called_once_with([
            "/usr/sbin/dhcping", "-i", "-s", "192.0.2.54",
            "-c", "192.0.2.55", "-h", "02:00:00:00:00:01",
        ])
        self.assertEqual(results[0][0:3], ("DHCP", "192.0.2.54", "UP"))

    def test_dhcp_rejects_missing_or_invalid_client_identity(self):
        config = {
            "DHCP_SERVER": "192.0.2.54",
            "DHCP_CLIENT_IP": "not-an-ip",
            "DHCP_CLIENT_MAC": "invalid-mac",
        }
        with patch.dict(os.environ, config, clear=True):
            with patch("service_checks.shutil.which", return_value="/usr/sbin/dhcping"):
                with patch("service_checks._run_external") as run:
                    results = service_checks.run_configured_checks()
        run.assert_not_called()
        self.assertEqual(results[0][0:3], ("DHCP", "192.0.2.54", "ERROR"))
        self.assertIn("DHCPINFORM requires", results[0][4])

    def test_invalid_http_configuration_is_reported_as_error(self):
        with patch.dict(os.environ, {"HTTP_CHECKS": "ftp://192.0.2.20/file"}, clear=True):
            results = service_checks.run_configured_checks()
        self.assertEqual(results[0][0:3], ("HTTP", "ftp://192.0.2.20/file", "ERROR"))
        self.assertIn("HTTP/HTTPS", results[0][4])

    def test_snmp_collector_rejects_default_public_community(self):
        with patch("service_checks.shutil.which", return_value="/usr/bin/snmpget"):
            with patch("service_checks._run_external") as run:
                with self.assertRaises(service_checks.CheckConfigurationError):
                    service_checks._snmp_numeric_value(
                        "192.0.2.1", "1.3.6.1.2.1.1.1.0", "public"
                    )
        run.assert_not_called()

    def test_snmp_numeric_parser_accepts_integer_suffix_and_plain_number(self):
        with patch("service_checks.shutil.which", return_value="/usr/bin/snmpget"):
            with patch("service_checks._run_external", side_effect=[
                "IF-MIB::ifOperStatus.1 = INTEGER: up(1)",
                "VENDOR-MIB::broadcastPercent.1 = Gauge32: 62.5",
            ]):
                interface_value = service_checks._snmp_numeric_value(
                    "192.0.2.1", "1.3.6.1.2.1.2.2.1.8.1", "lab-readonly"
                )
                broadcast_value = service_checks._snmp_numeric_value(
                    "192.0.2.2", "1.3.6.1.4.1.999.1", "lab-readonly"
                )
        self.assertEqual(interface_value, 1.0)
        self.assertEqual(broadcast_value, 62.5)

    def test_snmp_interface_check_returns_operational_state(self):
        config = {
            "SNMP_COMMUNITY": "lab-readonly",
            "SNMP_INTERFACE_CHECKS": "GigabitEthernet0/1@192.0.2.1@1.3.6.1.2.1.2.2.1.8.1",
        }
        with patch.dict(os.environ, config, clear=True):
            with patch("service_checks._snmp_numeric_value", return_value=2):
                results = service_checks.run_configured_checks()
        self.assertEqual(results[0][0:3], ("SNMP_INTERFACE", "GigabitEthernet0/1", "UP"))
        self.assertEqual(results[0][4], "SNMP_HOST=192.0.2.1; INTERFACE_STATE=DOWN")

    def test_snmp_port_vlan_check_returns_validated_vlan(self):
        config = {
            "SNMP_COMMUNITY": "lab-readonly",
            "SNMP_PORT_VLAN_CHECKS": "192.0.2.20@192.0.2.2@1.3.6.1.4.1.9.9.46.1.6.1.1.1.1",
        }
        with patch.dict(os.environ, config, clear=True):
            with patch("service_checks._snmp_numeric_value", return_value=20):
                results = service_checks.run_configured_checks()
        self.assertEqual(results[0][0:3], ("SNMP_PORT_VLAN", "192.0.2.20", "UP"))
        self.assertEqual(results[0][4], "SNMP_HOST=192.0.2.2; PORT_VLAN=20")

    def test_snmp_broadcast_check_returns_percentage(self):
        config = {
            "SNMP_COMMUNITY": "lab-readonly",
            "SNMP_BROADCAST_CHECKS": "20@192.0.2.2@1.3.6.1.4.1.9.9.XX.1",
        }
        with patch.dict(os.environ, config, clear=True):
            with patch("service_checks._snmp_numeric_value", return_value=62.5):
                results = service_checks.run_configured_checks()
        self.assertEqual(results[0][0:3], ("SNMP_BROADCAST", "20", "UP"))
        self.assertEqual(results[0][4], "SNMP_HOST=192.0.2.2; BROADCAST_PERCENT=62.5")

    def test_snmp_telemetry_rejects_out_of_range_vlan_and_broadcast_values(self):
        config = {
            "SNMP_COMMUNITY": "lab-readonly",
            "SNMP_PORT_VLAN_CHECKS": "192.0.2.20@192.0.2.2@1.3.6.1.2.1.1.1.0",
            "SNMP_BROADCAST_CHECKS": "20@192.0.2.2@1.3.6.1.2.1.1.1.0",
        }
        with patch.dict(os.environ, config, clear=True):
            with patch("service_checks._snmp_numeric_value", side_effect=[4095, 120]):
                results = service_checks.run_configured_checks()
        self.assertEqual([item[2] for item in results], ["ERROR", "ERROR"])

    def test_service_timeout_reads_environment_and_is_bounded(self):
        original = service_checks.TIMEOUT
        try:
            with patch.dict(os.environ, {"SERVICE_CHECK_TIMEOUT": "5.5"}, clear=True):
                importlib.reload(service_checks)
                self.assertEqual(service_checks.TIMEOUT, 5.5)
            with patch.dict(os.environ, {"SERVICE_CHECK_TIMEOUT": "999"}, clear=True):
                importlib.reload(service_checks)
                self.assertEqual(service_checks.TIMEOUT, 30.0)
        finally:
            with patch.dict(os.environ, {"SERVICE_CHECK_TIMEOUT": str(original)}, clear=True):
                importlib.reload(service_checks)


    def test_snmp_target_preserves_host_for_success_and_network_failure(self):
        config = {
            "SNMP_COMMUNITY": "lab-read-only",
            "SNMP_TARGETS": "Server-Agent@192.168.40.11",
        }
        with patch.dict(os.environ, config, clear=True):
            with patch("service_checks.shutil.which", return_value="/usr/bin/snmpget"):
                with patch("service_checks._run_external", return_value="SNMPv2-MIB::sysDescr.0 = STRING: lab"):
                    success = service_checks.run_configured_checks()
                with patch("service_checks._run_external", side_effect=RuntimeError("timeout")):
                    failure = service_checks.run_configured_checks()
        self.assertEqual(success[0][0:3], ("SNMP", "Server-Agent", "UP"))
        self.assertIn("SNMP_HOST=192.168.40.11", success[0][4])
        self.assertEqual(failure[0][0:3], ("SNMP", "Server-Agent", "DOWN"))
        self.assertIn("SNMP_HOST=192.168.40.11", failure[0][4])


if __name__ == "__main__":
    unittest.main()


    def test_invalid_tcp_port_is_configuration_error_not_service_outage(self):
        with patch.dict(os.environ, {"TCP_CHECKS": "Bad-Port@192.0.2.10:70000"}, clear=True):
            with patch("service_checks.socket.create_connection") as connect:
                results = service_checks.run_configured_checks()
        self.assertEqual(results[0][0:3], ("TCP", "Bad-Port@192.0.2.10:70000", "ERROR"))
        connect.assert_not_called()

    def test_invalid_http_port_is_configuration_error_not_service_outage(self):
        with patch.dict(os.environ, {"HTTP_CHECKS": "http://192.0.2.20:99999/health"}, clear=True):
            with patch("service_checks.urllib.request.urlopen") as open_url:
                results = service_checks.run_configured_checks()
        self.assertEqual(results[0][0:3], ("HTTP", "http://192.0.2.20:99999/health", "ERROR"))
        open_url.assert_not_called()

    def test_invalid_dns_server_is_configuration_error_not_service_outage(self):
        with patch.dict(os.environ, {
            "DNS_SERVER": "not-an-ip",
            "DNS_QUERY_NAME": "lab.example.test",
        }, clear=True):
            results = service_checks.run_configured_checks()
        self.assertEqual(results[0][0:3], ("DNS", "not-an-ip -> lab.example.test", "ERROR"))


    def test_invalid_snmp_host_is_configuration_error_not_agent_outage(self):
        config = {"SNMP_TARGETS": "Router@not-an-ip", "SNMP_COMMUNITY": "lab-read-only"}
        with patch.dict(os.environ, config, clear=True):
            with patch("service_checks.shutil.which", return_value="/usr/bin/snmpget"):
                with patch("service_checks._run_external") as run:
                    results = service_checks.run_configured_checks()
        self.assertEqual(results[0][0:3], ("SNMP", "Router", "ERROR"))
        run.assert_not_called()

    def test_invalid_snmp_cpu_oid_is_configuration_error_not_agent_outage(self):
        config = {
            "SNMP_CPU_CHECKS": "Router@192.0.2.1@not-an-oid",
            "SNMP_COMMUNITY": "lab-read-only",
        }
        with patch.dict(os.environ, config, clear=True):
            with patch("service_checks.shutil.which", return_value="/usr/bin/snmpget"):
                with patch("service_checks._run_external") as run:
                    results = service_checks.run_configured_checks()
        self.assertEqual(results[0][0:3], ("SNMP_CPU", "192.0.2.1", "ERROR"))
        run.assert_not_called()


    def test_snmp_interface_network_failure_keeps_agent_host_context(self):
        config = {
            "SNMP_COMMUNITY": "lab-readonly",
            "SNMP_INTERFACE_CHECKS": "Server-Interface@192.0.2.11@1.3.6.1.2.1.2.2.1.8.1",
        }
        with patch.dict(os.environ, config, clear=True):
            with patch("service_checks._snmp_numeric_value", side_effect=RuntimeError("timeout")):
                results = service_checks.run_configured_checks()
        self.assertEqual(results[0][0:3], ("SNMP_INTERFACE", "Server-Interface", "DOWN"))
        self.assertIn("SNMP_HOST=192.0.2.11", results[0][4])


    def test_unsupported_snmp_oid_is_configuration_error_not_agent_outage(self):
        config = {
            "SNMP_COMMUNITY": "lab-readonly",
            "SNMP_INTERFACE_CHECKS": "Server-Interface@192.0.2.11@1.3.6.1.2.1.2.2.1.8.999",
        }
        with patch.dict(os.environ, config, clear=True):
            with patch("service_checks.shutil.which", return_value="/usr/bin/snmpget"):
                with patch(
                    "service_checks._run_external",
                    side_effect=RuntimeError("No Such Object available on this agent at this OID"),
                ):
                    results = service_checks.run_configured_checks()
        self.assertEqual(results[0][0:3], ("SNMP_INTERFACE", "Server-Interface", "ERROR"))
