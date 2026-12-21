"""Unit tests for ICMP parsing and bounded concurrent probe behavior."""
import unittest
from unittest.mock import patch
from subprocess import CompletedProcess

import monitor_db


class PingProbeTests(unittest.TestCase):
    def test_ping_uses_five_packets_and_parses_partial_loss(self):
        output = (
            "64 bytes from 192.0.2.10: icmp_seq=1 ttl=64 time=10.0 ms\\n"
            "5 packets transmitted, 4 received, 20% packet loss"
        )
        with patch("monitor_db.platform.system", return_value="Linux"), patch(
            "monitor_db.subprocess.run",
            return_value=CompletedProcess(
                args=["ping"], returncode=0, stdout=output, stderr=""
            ),
        ) as run:
            up, latency, loss = monitor_db.ping_ip("192.0.2.10")

        self.assertEqual((up, latency, loss), (1, 10.0, 20.0))
        command = run.call_args.args[0]
        self.assertEqual(command[command.index("-c") + 1], "5")
        self.assertGreaterEqual(run.call_args.kwargs["timeout"], 8)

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


if __name__ == "__main__":
    unittest.main()
