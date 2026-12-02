# Host-Based IDS

A lightweight, rule-based intrusion detection system for Linux hosts. It uses
Python and Scapy to monitor incoming IPv4 TCP and ICMP traffic addressed to the
protected host, track traffic sources independently, and log alerts for later
analysis. Detection thresholds are configurable, and new rules can be added
without changing the capture loop.

## Detection rules

| Rule | Default trigger |
| --- | --- |
| `ICMP_RATE` | 100 ICMP echo requests within 1 second |
| `PORT_SCAN` | TCP SYN packets without ACK to 20 distinct destination ports within 10 seconds |
| `TCP_FLAGS` | TCP packets with NULL or Xmas flag patterns |

Alert cooldowns default to 5 seconds per rule and source/destination pair.
Edit `config.json` to change thresholds, the capture interface, or the output
directory. Restart the IDS to apply changes.

## Debian lab setup

The report's VirtualBox lab uses Debian as the protected host (`192.168.56.20`)
and Kali to generate test traffic (`192.168.56.10`) on the internal `HBIDS-Labs`
network. To reproduce this setup, copy the project to the Debian VM.

```bash
sudo apt update
sudo apt install python3 python3-scapy iproute2
ip -br addr
```

Check that `config.json` names the interface with the protected IP address.
The default interface is `enp0s3`. Start the IDS from the project directory.

```bash
sudo python3 ids.py
```

Use `--quiet` to hide per-packet output while keeping alerts visible. After
`READY` appears, run `ping -4 -n -c 5 192.168.56.20` from Kali to check capture.
Debian should show five echo requests if all arrive. Press Ctrl+C to stop and
save the run summary.

## Run results

Each run saves four files in a timestamped folder under `results/`.

- `alerts.jsonl` records one JSON object per alert.
- `config.json` preserves the settings used for the run.
- `runtime.log` records startup, shutdown, and errors.
- `summary.json` records packet, alert, and suppression counts.

## Verification

Run the offline tests with Scapy installed. Capture privileges are unnecessary.

```bash
python3 -m unittest discover -s tests -v
```

For live evaluation, start a fresh IDS run for each of the four lab scenarios.
Check that normal traffic produces zero alerts and that the port scan, ICMP rate,
and TCP flag scenarios produce their expected alerts. Repeat each scenario at
least three times with fixed settings and save the run folder, traffic generator
output, and a packet capture for each trial.

