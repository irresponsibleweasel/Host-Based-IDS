"""Check configuration, rule dispatch, cooldowns, and capture startup offline."""

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from scapy.layers.inet import ICMP, IP

import ids
import reporting
from rules.icmp_rate import ICMPRateRule


class IDSIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.config_path = Path(self.work.name) / "config.json"
        self.settings = {"interface": "lab0", "protected_ip": "192.168.56.20"}
        self.write_config()
        self.config = ids.load_config(self.config_path)
        ids.initialize_ids(self.config)
        ids.initialize_output(self.config)

    def write_config(self):
        self.config_path.write_text(json.dumps(self.settings), encoding="utf-8")

    def request(self, source="192.168.56.10"):
        return IP(src=source, dst="192.168.56.20") / ICMP(type=8)

    def alert(self, rule="ICMP_RATE", source="192.168.56.10", destination="192.168.56.20"):
        return {
            "rule": rule, "source": source, "destination": destination,
            "details": {"requests": 100},
        }

    def test_minimal_config_uses_detection_defaults(self):
        self.assertEqual(self.config["icmp_rate"], {
            "threshold": 100, "window_seconds": 1.0,
        })
        self.assertEqual(self.config["alert_cooldown_seconds"], 5.0)

    def test_invalid_rule_settings_fail_configuration(self):
        invalid_settings = [
            {"icmp_rate": []},
            *({"icmp_rate": {"threshold": value}}
              for value in [0, -1, True, 2.5, "100"]),
            *({"icmp_rate": {"window_seconds": value}}
              for value in [0, -1, True, "1", float("nan"), float("inf")]),
            *({"alert_cooldown_seconds": value}
              for value in [-1, True, "5", float("nan"), float("inf")]),
        ]
        for settings in invalid_settings:
            with self.subTest(settings=settings):
                self.settings = {
                    "interface": "lab0", "protected_ip": "192.168.56.20", **settings,
                }
                self.write_config()
                with self.assertRaises(ValueError):
                    ids.load_config(self.config_path)

    def test_cooldown_is_per_rule_source_and_destination(self):
        with contextlib.redirect_stdout(io.StringIO()):
            ids.handle_alert(self.alert(), 0.0)
            ids.handle_alert(self.alert(), 1.0)  # Same key: suppressed.
            ids.handle_alert(self.alert(rule="OTHER_RULE"), 1.0)
            ids.handle_alert(self.alert(source="192.168.56.30"), 1.0)
            ids.handle_alert(self.alert(destination="192.168.56.40"), 1.0)
            ids.handle_alert(self.alert(), 5.0)  # Boundary: cooldown has ended.
        self.assertEqual(ids.statistics['alerts_written'], 5)
        self.assertEqual(ids.statistics['notifications_suppressed'], 1)

    def test_zero_cooldown_prints_each_notification(self):
        self.config["alert_cooldown_seconds"] = 0
        ids.initialize_ids(self.config)
        with contextlib.redirect_stdout(io.StringIO()):
            ids.handle_alert(self.alert(), 0.0)
            ids.handle_alert(self.alert(), 0.0)
        self.assertEqual(ids.statistics['alerts_written'], 2)
        self.assertEqual(ids.statistics['notifications_suppressed'], 0)

    def test_detection_keeps_updating_during_cooldown(self):
        self.config["icmp_rate"] = {"threshold": 3, "window_seconds": 1.0}
        ids.initialize_ids(self.config)
        output = io.StringIO()
        with contextlib.redirect_stdout(output), \
             patch.object(ids.time, "monotonic", side_effect=[0, 0.1, 0.2, 0.3, 0.4, 6]):
            for _ in range(6):
                ids.process_packet(self.request())
        self.assertEqual(ids.statistics['icmp_echo_requests'], 6)
        self.assertEqual(ids.statistics['alerts_written'], 1)
        self.assertEqual(ids.statistics['notifications_suppressed'], 2)
        self.assertIn("requests=3", output.getvalue())
        timestamps = ids.rules[0].request_times_by_address_pair[("192.168.56.10", "192.168.56.20")]
        self.assertEqual(list(timestamps), [6])

    def test_all_registered_rules_receive_the_same_packet_time(self):
        class RecordingRule:
            def __init__(self):
                self.observations = []

            def check(self, packet, now):
                self.observations.append((packet, now))
                return None

        first, second = RecordingRule(), RecordingRule()
        ids.rules = [first, second]
        packet = self.request()
        with contextlib.redirect_stdout(io.StringIO()), \
             patch.object(ids.time, "monotonic", return_value=42.0) as clock:
            ids.process_packet(packet)
        self.assertEqual(first.observations, [(packet, 42.0)])
        self.assertEqual(second.observations, [(packet, 42.0)])
        clock.assert_called_once_with()

    def test_initializing_a_new_run_resets_rule_and_alert_state(self):
        previous_rule = ids.rules[0]
        with contextlib.redirect_stdout(io.StringIO()):
            ids.process_packet(self.request())
            ids.handle_alert(self.alert(), 0.0)
        ids.initialize_ids(self.config)
        self.assertIsInstance(ids.rules[0], ICMPRateRule)
        self.assertIsNot(ids.rules[0], previous_rule)
        self.assertEqual(ids.rules[0].request_times_by_address_pair, {})
        self.assertEqual(ids.last_alert_times, {})
        self.assertEqual(ids.statistics['icmp_echo_requests'], 0)
        self.assertEqual(ids.statistics['alerts_written'], 0)
        self.assertEqual(ids.statistics['notifications_suppressed'], 0)

    def test_main_loads_rule_settings_before_capture(self):
        self.settings["icmp_rate"] = {"threshold": 2, "window_seconds": 1.0}
        self.write_config()

        def capture(**options):
            self.assertEqual(options["iface"], "lab0")
            self.assertEqual(options["filter"],
                             "ip and dst host 192.168.56.20 and (tcp or icmp)")
            self.assertIs(options["store"], False)
            options["started_callback"]()
            with patch.object(ids.time, "monotonic", side_effect=[0.0, 0.1]):
                options["prn"](self.request())
                options["prn"](self.request())

        output = io.StringIO()
        with patch.object(sys, "argv", ["ids.py"]), \
             patch.object(ids, "CONFIG_PATH", self.config_path), \
             patch.object(ids, "get_if_list", return_value=["lab0"]), \
             patch.object(ids, "sniff", side_effect=capture), \
             contextlib.redirect_stdout(output):
            result = ids.main()
        self.assertEqual(result, 0)
        self.assertLess(output.getvalue().index("READY"), output.getvalue().index("ALERT"))
        self.assertIn("Alerts written: 1; notifications suppressed: 0", output.getvalue())


if __name__ == "__main__":
    unittest.main()
