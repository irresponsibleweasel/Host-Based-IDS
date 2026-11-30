"""Capture incoming traffic and pass packets to separate detection rules.

Each rule returns an alert dictionary or None. Read main() first, then follow
capture_packet(), process_packet(), and handle_alert(). Supporting modules
read configuration and write experiment files.
"""

import argparse
import sys
import time
from pathlib import Path

try:
    from scapy.all import ICMP, IP, TCP, get_if_list, sniff
    from scapy.error import Scapy_Exception
except ImportError:
    print(
        "Scapy is required. On Debian, install the capture dependencies with:\n"
        "  sudo apt install python3-scapy tcpdump iproute2",
        file=sys.stderr,
    )
    sys.exit(1)

import reporting
from configuration import load_config
from reporting import initialize_output, write_runtime, write_alert, save_summary

from rules.icmp_rate import ICMPRateRule
from rules.port_scan import PortScanRule
from rules.tcp_flags import TCPFlagsRule


# Settings and tracking state persist between packet callbacks.
CONFIG_PATH = Path(__file__).with_name("config.json")
rules = []
statistics = {}
last_alert_times = {}
alert_cooldown_seconds = 5.0
show_packets = True
output_error = None


def initialize_ids(config):
    """Create each rule once and reset counters and shared cooldown state."""
    global rules, statistics, alert_cooldown_seconds, output_error

    statistics = {
        "packets_processed": 0,
        "icmp_echo_requests": 0,
        "alerts_written": 0,
        "notifications_suppressed": 0,
        "alerts_by_rule": {},
        "suppressed_by_rule": {},
        "protocol_counts": {"TCP": 0, "ICMP": 0},
    }
    output_error = None
    last_alert_times.clear()
    alert_cooldown_seconds = config["alert_cooldown_seconds"]

    # Add future rule instances here; the packet-processing loop stays the same.
    rules = [
        ICMPRateRule(
            threshold=config["icmp_rate"]["threshold"],
            window_seconds=config["icmp_rate"]["window_seconds"],
        ),
        PortScanRule(
            threshold=config["port_scan"]["threshold"],
            window_seconds=config["port_scan"]["window_seconds"],
        ),
        TCPFlagsRule(),
    ]
    for name in ("ICMP_RATE", "PORT_SCAN", "TCP_FLAGS"):
        statistics['alerts_by_rule'][name] = 0
        statistics['suppressed_by_rule'][name] = 0


def handle_alert(alert, now):
    """Save and print an alert unless its rule/source/destination is in cooldown."""

    # Discard cooldown entries that can no longer suppress a notification.
    for key, last_time in list(last_alert_times.items()):
        if now - last_time >= alert_cooldown_seconds:
            del last_alert_times[key]

    rule_name = alert["rule"]
    # Each source gets its own cooldown, even when another source just alerted.
    key = (rule_name, alert["source"], alert["destination"])
    if key in last_alert_times:
        statistics['notifications_suppressed'] += 1
        suppressed_counts = statistics['suppressed_by_rule']
        suppressed_counts[rule_name] = suppressed_counts.get(rule_name, 0) + 1
        return

    # Save first: failed writes must not count as successfully logged alerts.
    write_alert(alert)
    last_alert_times[key] = now
    statistics['alerts_written'] += 1
    alert_counts = statistics['alerts_by_rule']
    alert_counts[rule_name] = alert_counts.get(rule_name, 0) + 1
    detail_parts = []
    for name, value in alert["details"].items():
        detail_parts.append(f"{name}={value}")
    details = ", ".join(detail_parts)
    print(
        f"ALERT | {alert['rule']} | source={alert['source']} | "
        f"destination={alert['destination']} | {details}",
        flush=True,
    )


def process_packet(packet):
    """Print packet information, update counters, and check every rule."""

    if not packet.haslayer(IP):
        return

    ip_packet = packet[IP]
    transport = ip_packet.payload

    # Inspect the direct payload: ICMP errors can contain a quoted packet
    # that should not be counted as a new request or TCP packet.
    if isinstance(transport, ICMP):
        statistics['protocol_counts']["ICMP"] += 1
        description = f"ICMP type={transport.type} code={transport.code}"

        # IPv4 ICMP type 8, code 0 identifies a ping echo request.
        if transport.type == 8 and transport.code == 0:
            statistics['icmp_echo_requests'] += 1
            description += f" echo request | total={statistics['icmp_echo_requests']}"

    elif isinstance(transport, TCP):
        statistics['protocol_counts']["TCP"] += 1
        description = f"TCP source port={transport.sport} destination port={transport.dport}"

    else:
        # For example, ignore fragments without a complete protocol header.
        return

    statistics['packets_processed'] += 1
    if show_packets:
        print(f"{ip_packet.src} -> {ip_packet.dst} | {description}", flush=True)

    # Rule state keeps updating even when an alert notification is suppressed.
    now = time.monotonic()
    for rule in rules:
        alert = rule.check(packet, now)
        if alert is not None:
            handle_alert(alert, now)


def capture_started():
    """Scapy calls this after opening capture, even if no packets arrive."""
    write_runtime("READY | Capture opened")
    print("READY. Send test traffic now. Press Ctrl+C to stop.", flush=True)


def capture_packet(packet):
    """Process one packet and remember a file error so capture can stop."""
    global output_error
    try:
        process_packet(packet)
    except OSError as error:
        # Scapy may catch callback exceptions. Save the error for main().
        output_error = error


def stop_after_output_error(packet):
    """Scapy checks this after each packet to decide whether to stop."""
    return output_error is not None


def finish_run(error_message):
    """Write final output, attempting the summary even if runtime logging fails."""
    if error_message:
        message = f"ERROR | {error_message}"
    else:
        message = "STOPPED"

    try:
        write_runtime(message)
    except OSError as error:
        print(f"Cannot update runtime log: {error}", file=sys.stderr)
        if error_message is None:
            error_message = f"Runtime log write failed: {error}"

    try:
        save_summary(statistics, error_message)
    except OSError as error:
        print(f"Cannot save summary: {error}", file=sys.stderr)
        if error_message is None:
            error_message = f"Summary write failed: {error}"

    return error_message


def main():
    """Load settings and capture until the user presses Ctrl+C."""
    global show_packets
    parser = argparse.ArgumentParser(
        description="Capture incoming TCP/ICMP traffic and check IDS rules."
    )
    parser.add_argument(
        "--quiet", action="store_true",
        help="hide individual packet lines; still print alerts and run information",
    )
    args = parser.parse_args()
    show_packets = not args.quiet

    try:
        config = load_config(CONFIG_PATH)
    except (OSError, ValueError, OverflowError) as error:
        print(f"Configuration error: {error}", file=sys.stderr)
        return 1

    interface = config["interface"]
    protected_ip = config["protected_ip"]
    capture_filter = f"ip and dst host {protected_ip} and (tcp or icmp)"
    initialize_ids(config)
    output_initialized = False
    error_message = None

    try:
        available_interfaces = get_if_list()
        if interface not in available_interfaces:
            print(
                f"Interface '{interface}' was not found.\n"
                f"Available interfaces: {', '.join(available_interfaces)}\n"
                "On Debian, use 'ip -br addr' to find the lab interface, "
                "then update 'interface' in the configuration file.",
                file=sys.stderr,
            )
            return 1

        # Capture never starts if its output files cannot be written.
        initialize_output(config)
        output_initialized = True
        write_runtime(f"Interface={interface} | Filter={capture_filter}")
        print(f"Results directory: {reporting.run_directory}")
        print(f"Opening capture on {interface}; protected IP: {protected_ip}")
        print(f"Capture filter: {capture_filter}")
        sniff(
            iface=interface,
            filter=capture_filter,
            prn=capture_packet,
            stop_filter=stop_after_output_error,
            store=False,  # Process packets without keeping them all in memory.
            promisc=False,  # Debian receives the test traffic directly.
            started_callback=capture_started,
        )
    except KeyboardInterrupt:
        pass
    except PermissionError as error:
        error_message = (
            f"Permission denied: {error}. Check output-directory permissions "
            "and run capture with 'sudo python3 ids.py' on Debian."
        )
    except (OSError, Scapy_Exception, RuntimeError) as error:
        error_message = f"Capture/output error: {error}"

    if output_error is not None:
        error_message = f"Alert output failed; capture stopped: {output_error}"

    if output_initialized:
        error_message = finish_run(error_message)

    if error_message is not None:
        print(error_message, file=sys.stderr)

    print(f"\nCapture stopped. ICMP echo requests received: {statistics['icmp_echo_requests']}")
    print(
        f"Alerts written: {statistics['alerts_written']}; "
        f"notifications suppressed: {statistics['notifications_suppressed']}"
    )
    return 1 if error_message else 0


if __name__ == "__main__":
    sys.exit(main())
