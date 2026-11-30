"""Check detection with synthetic packets and explicit monotonic timestamps."""

import unittest

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP

from rules.icmp_rate import ICMPRateRule


def echo_request(source="192.168.56.10", destination="192.168.56.20"):
    return IP(src=source, dst=destination) / ICMP(type=8, code=0)


class ICMPRateRuleTests(unittest.TestCase):
    def test_alert_starts_at_threshold(self):
        rule = ICMPRateRule(threshold=100, window_seconds=1.0)
        packet = echo_request()

        for index in range(99):
            self.assertIsNone(rule.check(packet, index * 0.005))

        alert = rule.check(packet, 0.495)
        self.assertEqual(alert, {
            "rule": "ICMP_RATE",
            "source": "192.168.56.10",
            "destination": "192.168.56.20",
            "details": {"requests": 100, "threshold": 100, "window_seconds": 1.0},
        })

    def test_normal_ping_does_not_alert(self):
        rule = ICMPRateRule(threshold=100, window_seconds=1.0)
        for second in range(120):
            self.assertIsNone(rule.check(echo_request(), float(second)))

    def test_window_slides_across_clock_seconds(self):
        rule = ICMPRateRule(threshold=3, window_seconds=1.0)
        self.assertIsNone(rule.check(echo_request(), 0.8))
        self.assertIsNone(rule.check(echo_request(), 1.1))
        self.assertEqual(rule.check(echo_request(), 1.2)["details"]["requests"], 3)

    def test_request_exactly_one_window_old_expires(self):
        rule = ICMPRateRule(threshold=2, window_seconds=1.0)
        self.assertIsNone(rule.check(echo_request(), 0.0))
        self.assertIsNone(rule.check(echo_request(), 1.0))

    def test_old_burst_does_not_trigger_a_later_ping(self):
        rule = ICMPRateRule(threshold=3, window_seconds=1.0)
        rule.check(echo_request(), 0.0)
        rule.check(echo_request(), 0.1)
        self.assertIsNotNone(rule.check(echo_request(), 0.2))
        self.assertIsNone(rule.check(echo_request(), 2.0))

    def test_source_destination_pairs_are_independent(self):
        rule = ICMPRateRule(threshold=2, window_seconds=1.0)
        self.assertIsNone(rule.check(echo_request(), 0.0))
        self.assertIsNone(rule.check(echo_request(source="192.168.56.30"), 0.1))
        self.assertIsNone(rule.check(echo_request(destination="192.168.56.40"), 0.2))
        alert = rule.check(echo_request(), 0.3)
        self.assertEqual(alert["details"]["requests"], 2)
        self.assertEqual(alert["source"], "192.168.56.10")
        self.assertEqual(alert["destination"], "192.168.56.20")

    def test_replies_errors_and_other_protocols_do_not_count(self):
        rule = ICMPRateRule(threshold=1, window_seconds=1.0)
        ignored_packets = [
            IP() / ICMP(type=0),
            IP() / ICMP(type=8, code=1),
            IP() / ICMP(type=3) / echo_request(),
            IP() / ICMP(type=11) / IP() / TCP(),
            IP() / TCP(), IP() / UDP(), IP(), ARP(), IPv6(),
        ]
        for packet in ignored_packets:
            with self.subTest(packet=packet.summary()):
                self.assertIsNone(rule.check(packet, 0.0))
        self.assertEqual(rule.request_times_by_address_pair, {})

    def test_inactive_pairs_are_removed_when_more_traffic_arrives(self):
        rule = ICMPRateRule(threshold=3, window_seconds=1.0)
        rule.check(echo_request(), 0.0)
        rule.check(echo_request(source="192.168.56.30"), 0.1)
        rule.check(IP() / TCP(), 2.0)
        self.assertEqual(rule.request_times_by_address_pair, {})

    def test_rule_instances_do_not_share_windows(self):
        first = ICMPRateRule(threshold=2, window_seconds=1.0)
        second = ICMPRateRule(threshold=2, window_seconds=1.0)
        first.check(echo_request(), 0.0)
        self.assertIsNone(second.check(echo_request(), 0.1))


if __name__ == "__main__":
    unittest.main()
