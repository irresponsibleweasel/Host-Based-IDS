"""Local offline verification; no packets are sent or captured from a device."""

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import ids
import reporting
from scapy.all import ARP, Ether, ICMP, IP, IPv6, TCP, UDP, sniff, wrpcap
from scapy.error import Scapy_Exception


class CaptureMilestoneTests(unittest.TestCase):
    def setUp(self):
        ids.statistics['icmp_echo_requests'] = 0
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.config_path = Path(self.work.name) / 'config.json'
        self.config_path.write_text(json.dumps({
            'interface': 'lab0', 'protected_ip': '192.168.56.20'
        }), encoding='utf-8')
        config = ids.load_config(self.config_path)
        ids.initialize_ids(config)
        ids.initialize_output(config)

    def run_main(self, capture=None, interfaces=None):
        output, errors = io.StringIO(), io.StringIO()
        with patch.object(sys, 'argv', ['ids.py']), \
             patch.object(ids, 'CONFIG_PATH', self.config_path), \
             patch.object(ids, 'get_if_list', return_value=interfaces or ['lab0']), \
             patch.object(ids, 'sniff', side_effect=capture) as mocked_capture, \
             contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            result = ids.main()
        return result, output.getvalue(), errors.getvalue(), mocked_capture

    def test_configuration_validation(self):
        self.assertEqual(ids.load_config(self.config_path)['protected_ip'], '192.168.56.20')
        invalid_settings = [
            [], {}, {'interface': '   ', 'protected_ip': '192.168.56.20'},
            {'interface': 'lab0', 'protected_ip': '::1'},
            {'interface': 'lab0', 'protected_ip': 123},
            {'interface': 'lab0', 'protected_ip': '192.168.56.20 or tcp'},
        ]
        for settings in invalid_settings:
            with self.subTest(settings=settings):
                self.config_path.write_text(json.dumps(settings), encoding='utf-8')
                with self.assertRaises(ValueError):
                    ids.load_config(self.config_path)
        self.config_path.write_text('{broken json', encoding='utf-8')
        with self.assertRaises(ValueError):
            ids.load_config(self.config_path)

    def test_real_scapy_offline_capture_counts_five_requests(self):
        packets = [
            Ether()/IP(src='192.168.56.10', dst='192.168.56.20')/ICMP(type=8, seq=i)
            for i in range(5)
        ]
        packets += [
            Ether()/IP(src='192.168.56.30', dst='192.168.56.20')/TCP(dport=80),
            Ether()/IP()/ICMP(type=0),
            Ether()/IP()/ICMP(type=8, code=1),
            Ether()/IP()/ICMP(type=3)/IP()/ICMP(type=8),
            Ether()/IP()/ICMP(type=3)/IP()/TCP(),
            Ether()/IP()/UDP(),
            Ether()/ARP(hwsrc='02:00:00:00:00:10', hwdst='00:00:00:00:00:00',
                        psrc='192.168.56.10', pdst='192.168.56.20'),
            Ether()/IPv6(src='fd00::10', dst='fd00::20')/TCP(),
        ]
        for packet in packets:
            packet.src = '02:00:00:00:00:10'
            packet.dst = '02:00:00:00:00:20'
        pcap_path = str(Path(self.work.name) / 'synthetic.pcap')
        wrpcap(pcap_path, packets)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            captured = sniff(offline=pcap_path, prn=ids.process_packet, store=False)
        self.assertEqual(ids.statistics['icmp_echo_requests'], 5)
        self.assertEqual(output.getvalue().count('echo request'), 5)
        self.assertIn('192.168.56.30 -> 192.168.56.20 | TCP', output.getvalue())
        self.assertEqual(len(captured), 0)

    def test_capture_settings_ready_and_shutdown(self):
        def simulate_capture(**options):
            self.assertEqual(options['iface'], 'lab0')
            self.assertEqual(options['filter'],
                             'ip and dst host 192.168.56.20 and (tcp or icmp)')
            self.assertIs(options['store'], False)
            self.assertIs(options['promisc'], False)
            options['started_callback']()
            for _ in range(5):
                options['prn'](IP(src='192.168.56.10', dst='192.168.56.20')/ICMP(type=8))
        result, output, errors, _ = self.run_main(capture=simulate_capture)
        self.assertEqual(result, 0)
        self.assertEqual(errors, '')
        self.assertLess(output.index('READY'), output.index('echo request'))
        self.assertIn('ICMP echo requests received: 5', output)

    def test_missing_interface_does_not_open_capture(self):
        result, output, errors, capture = self.run_main(interfaces=['lo'])
        self.assertEqual(result, 1)
        capture.assert_not_called()
        self.assertNotIn('READY', output)
        self.assertIn('ip -br addr', errors)

    def test_capture_errors_do_not_print_ready(self):
        for error in [PermissionError('denied'), Scapy_Exception('filter failed'),
                      OSError('device unavailable'), RuntimeError('pcap unavailable')]:
            with self.subTest(error=error):
                result, output, errors, _ = self.run_main(capture=error)
                self.assertEqual(result, 1)
                self.assertNotIn('READY', output)
                self.assertTrue(errors)

    def test_bad_configuration_does_not_open_capture(self):
        for content in ['[]', '{broken']:
            self.config_path.write_text(content, encoding='utf-8')
            result, output, errors, capture = self.run_main()
            self.assertEqual(result, 1)
            capture.assert_not_called()
            self.assertIn('Configuration error', errors)
        self.config_path.unlink()
        self.assertEqual(self.run_main()[0], 1)

    def test_ctrl_c_stops_cleanly(self):
        result, output, errors, _ = self.run_main(capture=KeyboardInterrupt())
        self.assertEqual(result, 0)
        self.assertIn('Capture stopped', output)
        self.assertEqual(errors, '')


if __name__ == '__main__':
    unittest.main(verbosity=2)
