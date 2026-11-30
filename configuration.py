"""Read and validate the lab settings in config.json."""

import json
import math
from ipaddress import IPv4Address
from pathlib import Path


def read_rule_settings(config, rule_name, default_threshold, default_window):
    """Read the two settings shared by the ICMP and port-scan rules."""
    settings = config.get(rule_name, {})
    if not isinstance(settings, dict):
        raise ValueError(f"'{rule_name}' must be a JSON object.")

    threshold = settings.get("threshold", default_threshold)
    # JSON true/false values are not valid packet or port counts.
    if type(threshold) is not int or threshold <= 0:
        raise ValueError(f"'{rule_name}.threshold' must be a positive integer.")

    window = settings.get("window_seconds", default_window)
    if type(window) not in (int, float):
        raise ValueError(f"'{rule_name}.window_seconds' must be a number.")
    if not math.isfinite(window) or window <= 0:
        raise ValueError(f"'{rule_name}.window_seconds' must be finite and positive.")

    return {"threshold": threshold, "window_seconds": window}


def load_config(config_path):
    """Read and check capture, rule, cooldown, and output settings."""
    with Path(config_path).open("r", encoding="utf-8") as config_file:
        config = json.load(config_file)

    if not isinstance(config, dict):
        raise ValueError("The configuration must be a JSON object.")

    interface = config.get("interface")
    if not isinstance(interface, str) or not interface.strip():
        raise ValueError("'interface' must be a nonempty interface name.")

    protected_ip = config.get("protected_ip")
    if not isinstance(protected_ip, str):
        raise ValueError("'protected_ip' must be an IPv4 address string.")

    # Validating the address also prevents invalid text entering the filter.
    protected_ip = str(IPv4Address(protected_ip.strip()))

    icmp_config = read_rule_settings(config, "icmp_rate", 100, 1.0)
    scan_config = read_rule_settings(config, "port_scan", 20, 10.0)
    if scan_config["threshold"] > 65536:
        raise ValueError("'port_scan.threshold' cannot exceed 65536 distinct ports.")

    cooldown = config.get("alert_cooldown_seconds", 5.0)
    if (
        isinstance(cooldown, bool)
        or not isinstance(cooldown, (int, float))
        or not math.isfinite(cooldown)
        or cooldown < 0
    ):
        raise ValueError("'alert_cooldown_seconds' must be a finite nonnegative number.")

    results_dir = config.get("results_dir", "results")
    if not isinstance(results_dir, str) or not results_dir.strip():
        raise ValueError("'results_dir' must be a nonempty directory path.")
    results_dir = Path(results_dir.strip()).expanduser()
    if not results_dir.is_absolute():
        # Relative output paths belong to the selected configuration's folder.
        results_dir = Path(config_path).resolve().parent / results_dir

    return {
        "interface": interface.strip(),
        "protected_ip": protected_ip,
        "icmp_rate": icmp_config,
        "port_scan": scan_config,
        "alert_cooldown_seconds": cooldown,
        "results_dir": str(results_dir.resolve()),
    }


