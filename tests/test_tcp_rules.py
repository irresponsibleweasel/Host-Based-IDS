"""Exercise scan windows, TCP bit patterns, and all three rules together."""

import contextlib
import io
import json
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scapy.layers.inet import ICMP, IP, TCP, UDP

import ids
import reporting
from rules.port_scan import PortScanRule
from rules.tcp_flags import TCPFlagsRule


def probe(port=80, flags="S", source="192.168.56.10", destination="192.168.56.20"):
    return IP(src=source, dst=destination) / TCP(sport=40000, dport=port, flags=flags)


class PortScanTests(unittest.TestCase):
    def test_threshold_and_sorted_ports(self):
        rule = PortScanRule(3, 10)
        self.assertIsNone(rule.check(probe(90), 0))
        self.assertIsNone(rule.check(probe(80), 1))
        alert = rule.check(probe(85), 2)
        self.assertEqual(alert["rule"], "PORT_SCAN")
        self.assertEqual(alert["details"]["ports"], [80, 85, 90])
        self.assertEqual(alert["details"]["distinct_ports"], 3)

    def test_repeated_port_is_only_counted_once(self):
        rule = PortScanRule(2, 10)
        for now in range(100):
            self.assertIsNone(rule.check(probe(), now * 0.01))

    def test_repeat_refreshes_its_expiration(self):
        rule = PortScanRule(2, 10)
        rule.check(probe(80), 0)
        rule.check(probe(80), 9)
        self.assertIsNotNone(rule.check(probe(81), 10))

    def test_exact_window_boundary_expires(self):
        rule = PortScanRule(2, 10)
        rule.check(probe(80), 0)
        self.assertIsNone(rule.check(probe(81), 10))

    def test_sources_and_targets_do_not_share_counts(self):
        rule = PortScanRule(2, 10)
        rule.check(probe(80), 0)
        self.assertIsNone(rule.check(probe(81, source="192.168.56.30"), 1))
        self.assertIsNone(rule.check(probe(81, destination="192.168.56.40"), 2))
        self.assertIsNotNone(rule.check(probe(81), 3))

    def test_non_syn_and_quoted_tcp_do_not_count(self):
        rule = PortScanRule(1, 10)
        packets = [probe(flags=f) for f in ["SA", "A", "R", "F", "", "FPU"]]
        packets += [IP()/ICMP(type=3)/probe(), IP()/UDP(), IP()]
        for packet in packets:
            self.assertIsNone(rule.check(packet, 0))

    def test_inactive_sources_removed_on_other_traffic(self):
        rule = PortScanRule(2, 10)
        rule.check(probe(), 0)
        rule.check(IP()/ICMP(type=8), 10)
        self.assertEqual(rule.ports_by_address_pair, {})


class TCPFlagsTests(unittest.TestCase):
    def test_all_nine_bit_combinations(self):
        rule = TCPFlagsRule()
        # Canonical NULL and Xmas encodings, including ECE/CWR/NS variants.
        accepted = {0, 41, 105, 169, 233, 297, 361, 425, 489}
        for flags in range(512):
            with self.subTest(flags=flags):
                alert = rule.check(probe(flags=flags), 0)
                self.assertEqual(alert is not None, flags in accepted)

    def test_null_and_xmas_details(self):
        rule = TCPFlagsRule()
        for flags, pattern in [("", "NULL"), ("FPU", "XMAS")]:
            alert = rule.check(probe(123, flags), 0)
            self.assertEqual(alert["rule"], "TCP_FLAGS")
            self.assertEqual(alert["details"]["pattern"], pattern)
            self.assertEqual(alert["details"]["destination_port"], 123)

    def test_quoted_flags_and_non_tcp_ignored(self):
        rule = TCPFlagsRule()
        for packet in [IP()/ICMP(type=3)/probe(flags=""), IP()/UDP(), IP()]:
            self.assertIsNone(rule.check(packet, 0))


class CompletedIDSIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.path = Path(self.work.name)/"config.json"
        self.settings = {
            "interface": "lab0", "protected_ip": "192.168.56.20",
            "icmp_rate": {"threshold": 2, "window_seconds": 1},
            "port_scan": {"threshold": 2, "window_seconds": 10},
        }
        self.path.write_text(json.dumps(self.settings))

    def test_all_rules_write_alerts_and_separate_summary_counts(self):
        config = ids.load_config(self.path)
        ids.initialize_ids(config)
        ids.initialize_output(config)
        echo = IP(src="192.168.56.10", dst="192.168.56.20")/ICMP(type=8)
        packets = [echo, echo, echo, probe(80), probe(81), probe(82),
                   probe(flags=""), probe(flags="FPU"), probe(flags="FPU")]
        with contextlib.redirect_stdout(io.StringIO()), \
             patch.object(ids.time, "monotonic", side_effect=[0, .1, .2, 1, 2, 3, 4, 5, 10]):
            for packet in packets:
                ids.process_packet(packet)
        ids.save_summary(ids.statistics)
        records = [json.loads(line) for line in
                   (reporting.run_directory/"alerts.jsonl").read_text().splitlines()]
        self.assertEqual([record["rule"] for record in records],
                         ["ICMP_RATE", "PORT_SCAN", "TCP_FLAGS", "TCP_FLAGS"])
        self.assertEqual(records[-1]["details"]["pattern"], "XMAS")
        summary = json.loads((reporting.run_directory/"summary.json").read_text())
        self.assertEqual(summary["alerts_by_rule"],
                         {"ICMP_RATE": 1, "PORT_SCAN": 1, "TCP_FLAGS": 2})
        self.assertEqual(summary["suppressed_by_rule"],
                         {"ICMP_RATE": 1, "PORT_SCAN": 1, "TCP_FLAGS": 1})
        self.assertEqual(summary["protocol_counts"], {"TCP": 6, "ICMP": 3})

    def test_two_sources_trigger_each_rule_independently(self):
        config = ids.load_config(self.path)
        ids.initialize_ids(config)
        ids.initialize_output(config)
        source_a = "192.168.56.10"
        source_b = "192.168.56.30"
        echo_a = IP(src=source_a, dst="192.168.56.20") / ICMP(type=8)
        echo_b = IP(src=source_b, dst="192.168.56.20") / ICMP(type=8)
        packets = [
            echo_a, echo_b, echo_a, echo_b, echo_a, echo_b,
            probe(80, source=source_a), probe(80, source=source_b),
            probe(81, source=source_a), probe(81, source=source_b),
            probe(flags="", source=source_a), probe(flags="FPU", source=source_b),
        ]
        times = [index / 10 for index in range(len(packets))]
        with contextlib.redirect_stdout(io.StringIO()), \
             patch.object(ids.time, "monotonic", side_effect=times):
            for packet in packets:
                ids.process_packet(packet)
        records = [json.loads(line) for line in
                   (reporting.run_directory / "alerts.jsonl").read_text().splitlines()]
        self.assertEqual(len(records), 6)
        for rule_name in ["ICMP_RATE", "PORT_SCAN", "TCP_FLAGS"]:
            sources = {record["source"] for record in records if record["rule"] == rule_name}
            self.assertEqual(sources, {source_a, source_b})
        self.assertEqual(ids.statistics["notifications_suppressed"], 2)

    def test_invalid_scan_settings(self):
        cases = [[], {"threshold": 0}, {"threshold": True}, {"threshold": 1.5},
                 {"threshold": 65537}, {"window_seconds": 0},
                 {"window_seconds": float("inf")}, {"window_seconds": "10"}]
        for settings in cases:
            with self.subTest(settings=settings):
                self.settings["port_scan"] = settings
                self.path.write_text(json.dumps(self.settings))
                with self.assertRaises(ValueError):
                    ids.load_config(self.path)

    def test_quiet_mode_and_ctrl_c_save_results(self):

        def capture(**options):
            options["started_callback"]()
            with patch.object(ids.time, "monotonic", side_effect=[0, 1]):
                options["prn"](probe(80))
                options["prn"](probe(81))
            raise KeyboardInterrupt

        output = io.StringIO()
        try:
            with patch.object(sys, "argv", ["ids.py", "--quiet"]), \
                 patch.object(ids, "CONFIG_PATH", self.path), \
                 patch.object(ids, "get_if_list", return_value=["lab0"]), \
                 patch.object(ids, "sniff", side_effect=capture), \
                 contextlib.redirect_stdout(output):
                self.assertEqual(ids.main(), 0)
            self.assertIn("ALERT | PORT_SCAN", output.getvalue())
            self.assertNotIn("TCP source port=", output.getvalue())
            summary = json.loads((reporting.run_directory/"summary.json").read_text())
            self.assertEqual(summary["status"], "stopped")
            self.assertEqual(summary["packets_processed"], 2)
        finally:
            ids.show_packets = True


if __name__ == "__main__":
    unittest.main()
