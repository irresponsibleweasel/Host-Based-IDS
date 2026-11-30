"""Verify persistent output and shutdown without live capture privileges."""

import contextlib
from datetime import datetime, timedelta
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from scapy.layers.inet import ICMP, IP
from scapy.error import Scapy_Exception

import ids
import reporting


class PersistentLoggingTests(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.config_path = Path(self.work.name) / "config.json"
        self.settings = {
            "interface": "lab0",
            "protected_ip": "192.168.56.20",
            "icmp_rate": {"threshold": 2, "window_seconds": 1.0},
            "results_dir": "results",
        }
        self.config_path.write_text(json.dumps(self.settings), encoding="utf-8")
        self.config = ids.load_config(self.config_path)
        ids.initialize_ids(self.config)
        ids.initialize_output(self.config)

    def alert(self, source="192.168.56.10"):
        return {
            "rule": "ICMP_RATE", "source": source, "destination": "192.168.56.20",
            "details": {"requests": 2, "threshold": 2, "window_seconds": 1.0},
        }

    def read_alerts(self):
        text = (reporting.run_directory / "alerts.jsonl").read_text(encoding="utf-8")
        return [json.loads(line) for line in text.splitlines()]

    def run_main(self, capture):
        output, errors = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", ["ids.py"]), \
             patch.object(ids, "CONFIG_PATH", self.config_path), \
             patch.object(ids, "get_if_list", return_value=["lab0"]), \
             patch.object(ids, "sniff", side_effect=capture) as mocked_capture, \
             contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            result = ids.main()
        return result, output.getvalue(), errors.getvalue(), mocked_capture

    def test_relative_results_path_uses_configuration_directory(self):
        self.assertEqual(Path(self.config["results_dir"]),
                         self.config_path.parent / "results")

    def test_bad_results_paths_are_rejected(self):
        for value in [None, "", "  ", [], {}, False]:
            with self.subTest(value=value):
                self.settings["results_dir"] = value
                self.config_path.write_text(json.dumps(self.settings), encoding="utf-8")
                with self.assertRaises(ValueError):
                    ids.load_config(self.config_path)

    def test_each_run_gets_its_own_files_and_config_snapshot(self):
        first_directory = reporting.run_directory
        with contextlib.redirect_stdout(io.StringIO()):
            ids.handle_alert(self.alert(), 0.0)
        first_log = (first_directory / "alerts.jsonl").read_text(encoding="utf-8")
        ids.initialize_ids(self.config)
        ids.initialize_output(self.config)
        self.assertNotEqual(reporting.run_directory, first_directory)
        self.assertEqual((first_directory / "alerts.jsonl").read_text(encoding="utf-8"),
                         first_log)
        self.assertEqual(self.read_alerts(), [])
        self.assertEqual(json.loads((reporting.run_directory / "config.json").read_text()),
                         self.config)

    def test_alert_lines_are_valid_complete_and_readable_before_shutdown(self):
        original = self.alert()
        with contextlib.redirect_stdout(io.StringIO()):
            ids.handle_alert(original, 0.0)
            ids.handle_alert(self.alert(source="192.168.56.30"), 0.1)
        records = self.read_alerts()
        self.assertEqual(len(records), 2)
        self.assertNotIn("timestamp", original)  # The rule's result is not modified.
        for record in records:
            self.assertEqual(record["run_id"], reporting.run_id)
            self.assertEqual(datetime.fromisoformat(record["timestamp"]).utcoffset(),
                             timedelta(0))
            self.assertEqual(record["rule"], "ICMP_RATE")
            self.assertEqual(record["destination"], "192.168.56.20")
            self.assertEqual(record["details"], original["details"])
        self.assertFalse((reporting.run_directory / "summary.json").exists())

    def test_cooldown_suppresses_duplicate_file_records(self):
        with contextlib.redirect_stdout(io.StringIO()):
            ids.handle_alert(self.alert(), 0.0)
            ids.handle_alert(self.alert(), 1.0)
            ids.handle_alert(self.alert(), 5.0)
        self.assertEqual(len(self.read_alerts()), 2)
        ids.save_summary(ids.statistics)
        summary = json.loads((reporting.run_directory / "summary.json").read_text())
        self.assertEqual(summary["alerts_written"], 2)
        self.assertEqual(summary["notifications_suppressed"], 1)

    def test_failed_alert_write_does_not_advance_cooldown_or_alert_count(self):
        with patch.object(Path, "open", side_effect=OSError("disk full")), \
             self.assertRaises(OSError):
            ids.handle_alert(self.alert(), 0.0)
        self.assertEqual(ids.statistics['alerts_written'], 0)
        self.assertEqual(ids.last_alert_times, {})

    def test_main_saves_alert_and_summary_on_ctrl_c(self):
        def capture(**options):
            self.assertTrue((reporting.run_directory / "alerts.jsonl").exists())
            options["started_callback"]()
            packet = IP(src="192.168.56.10", dst="192.168.56.20") / ICMP(type=8)
            with patch.object(ids.time, "monotonic", side_effect=[0.0, 0.1, 0.2]):
                for _ in range(3):
                    options["prn"](packet)
            self.assertFalse(options["stop_filter"](packet))
            raise KeyboardInterrupt

        result, output, errors, _ = self.run_main(capture)
        self.assertEqual(result, 0)
        self.assertEqual(errors, "")
        self.assertIn("Results directory:", output)
        self.assertEqual(len(self.read_alerts()), 1)
        summary = json.loads((reporting.run_directory / "summary.json").read_text())
        self.assertEqual(summary["status"], "stopped")
        self.assertIsNone(summary["error"])
        self.assertEqual(summary["packets_processed"], 3)
        self.assertEqual(summary["icmp_echo_requests"], 3)
        self.assertEqual(summary["alerts_written"], 1)
        self.assertEqual(summary["notifications_suppressed"], 1)
        runtime = (reporting.run_directory / "runtime.log").read_text()
        self.assertIn("READY", runtime)
        self.assertIn("STOPPED", runtime)

    def test_output_startup_failure_prevents_capture_and_ready(self):
        with patch.object(ids, "initialize_output", side_effect=PermissionError("read-only")):
            result, output, errors, capture = self.run_main(None)
        self.assertEqual(result, 1)
        capture.assert_not_called()
        self.assertNotIn("READY", output)
        self.assertIn("read-only", errors)

    def test_capture_failure_is_recorded_in_runtime_log_and_summary(self):
        result, output, errors, _ = self.run_main(Scapy_Exception("filter failed"))
        self.assertEqual(result, 1)
        self.assertNotIn("READY", output)
        self.assertIn("filter failed", errors)
        summary = json.loads((reporting.run_directory / "summary.json").read_text())
        self.assertEqual(summary["status"], "error")
        self.assertIn("filter failed", summary["error"])
        self.assertIn("filter failed", (reporting.run_directory / "runtime.log").read_text())

    def test_alert_write_failure_stops_capture_and_returns_an_error(self):
        def capture(**options):
            options["started_callback"]()
            packet = IP(src="192.168.56.10", dst="192.168.56.20") / ICMP(type=8)
            with patch.object(ids, "write_alert", side_effect=OSError("disk full")), \
                 patch.object(ids.time, "monotonic", side_effect=[0.0, 0.1]):
                options["prn"](packet)
                self.assertFalse(options["stop_filter"](packet))
                options["prn"](packet)
                self.assertTrue(options["stop_filter"](packet))

        result, _, errors, _ = self.run_main(capture)
        self.assertEqual(result, 1)
        self.assertIn("Alert output failed", errors)
        self.assertEqual(self.read_alerts(), [])
        summary = json.loads((reporting.run_directory / "summary.json").read_text())
        self.assertEqual(summary["status"], "error")
        self.assertEqual(summary["alerts_written"], 0)

    def test_summary_is_attempted_even_if_shutdown_runtime_logging_fails(self):
        with patch.object(ids, "write_runtime", side_effect=[None, OSError("disk full")]):
            result, _, errors, _ = self.run_main(None)
        self.assertEqual(result, 1)
        self.assertIn("Cannot update runtime log", errors)
        summary = json.loads((reporting.run_directory / "summary.json").read_text())
        self.assertEqual(summary["status"], "error")

    def test_summary_write_failure_is_reported(self):
        with patch.object(ids, "save_summary", side_effect=OSError("disk full")):
            result, _, errors, _ = self.run_main(None)
        self.assertEqual(result, 1)
        self.assertIn("Cannot save summary", errors)


if __name__ == "__main__":
    unittest.main()
