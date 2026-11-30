# Host-Based IDS

A small Python IDS for the Debian victim VM. It captures incoming IPv4 TCP/ICMP
traffic and detects excessive ICMP, TCP port scans, and NULL/Xmas TCP flags.
Each detection rule lives in its own Python file.
Alerts and run results are saved for later analysis.

## Source files

```text
Host-Based IDS/
├── ids.py                  # Main flow, packet capture, rule calls, cooldowns
├── configuration.py        # Read and check the lab settings
├── reporting.py            # Save alerts, runtime log, and summary
├── config.json             # Interface, protected address, thresholds, cooldown
├── requirements.txt        # Scapy dependency
├── rules/
│   ├── __init__.py          # Identifies rules as a Python package
│   ├── icmp_rate.py         # ICMP sliding-window detection
│   ├── port_scan.py         # Distinct-port SYN scan detection
│   └── tcp_flags.py         # NULL and Xmas flag detection
├── tests/                  # Offline rule, integration, and logging checks
└── results/                # Created automatically; excluded from Git
    └── <UTC-run-id>/
        ├── alerts.jsonl    # One JSON object per emitted alert
        ├── config.json     # Validated configuration used for this run
        ├── runtime.log     # Startup, capture readiness, shutdown, and errors
        └── summary.json    # Final packet/alert counts and run status
```

`ids.py` creates rule instances once in `initialize_ids()`. For each supported
packet, `process_packet()` calls every rule's `check(packet, now)` method, using
`time.monotonic()` for time measurements. Each method returns `None` or an alert
dictionary containing `rule`, `source`, `destination`, and a `details` dictionary.
`handle_alert()` applies the shared cooldown, writes the alert to `alerts.jsonl`,
and prints it. Rules keep updating their state during cooldown and do not
capture traffic or write files.

To add another rule, give its class the same `check(packet, now)` method, then
import and add its instance in `initialize_ids()`. The capture loop stays the same.

To read the program, start with `main()` in `ids.py`: it reads the settings,
initializes the rules and output files, starts capture, then saves final results.
Scapy calls the ordinary functions `capture_started()`, `capture_packet()`, and
`stop_after_output_error()` during capture. `capture_packet()` calls
`process_packet()`, which checks each rule and passes alerts to `handle_alert()`.
`finish_run()` writes the final runtime message and summary.

The small rule classes keep their dictionaries between packets. Each window
rule has a separate function for removing expired observations before it counts
the current packet. TCP flag checks use named bit values and explicit Boolean
variables. Configuration checks shared by the two window rules are in
`read_rule_settings()` in `configuration.py`. A single `statistics` dictionary
in `ids.py` groups the packet, alert, and suppression counters. `reporting.py`
writes this dictionary into the final summary. The program runs one capture
in one process.

Each rule object simply remembers observations between calls to `check()`.
The comments in the rule files show concrete examples of the stored data.
ICMP uses a queue: add each new timestamp at the back and remove expired times
from the front. Port scanning uses a dictionary: each destination port maps to
the time it was last observed. Both structures are grouped by source and
destination address, so observations from different sources remain separate.

## Lab settings

- VirtualBox internal network: `HBIDS-Labs`
- Debian victim: `192.168.56.20`
- Kali traffic generator: `192.168.56.10`

The monitor uses Debian's interface name, not the VirtualBox network name.
Packets from any source can be counted.

## Run on Debian

Install the dependencies if they are not already installed:

```bash
sudo apt update
sudo apt install python3 python3-scapy tcpdump iproute2
```

Copy `ids.py`, `configuration.py`, `reporting.py`, `config.json`, and the entire
`rules/` directory to Debian,
keeping their relative locations. Find the interface that has address
`192.168.56.20`:

```bash
ip -br addr
```

`config.json` currently uses `enp0s3`. Check that this is the interface shown
with the victim address and change it if necessary.

From the directory containing the files, start capture:

```bash
sudo python3 ids.py
```

Use `sudo python3 ids.py --quiet` for measured experiments to hide individual
packet lines while keeping alerts and run information visible. Stop with Ctrl+C
to save the summary. No service or automatic startup is required.

On Kali, install the experiment tools if needed:

```bash
sudo apt install nmap iputils-ping iproute2
```

The program always reads `config.json` beside `ids.py`, even when started from
another directory. Edit that file before each experiment; restart the IDS to
use changed settings. `requirements.txt` lists the Python dependency for an
optional virtual environment; Debian's package installation above is sufficient.

## First capture check

Wait for `READY` on Debian, then run this on Kali:

```bash
ping -4 -n -c 5 -i 1 192.168.56.20
```

With no other ping traffic, Debian should print five echo requests from
`192.168.56.10`, with the total reaching `5`. Press Ctrl+C on Debian to stop
and print the final count. The destination filter excludes Debian's outgoing
replies to Kali. The displayed echo-request total counts all requests in the run;
the ICMP rule separately tracks requests in its sliding window.

## ICMP-rate rule

The default settings in `config.json` trigger an alert at **100 echo requests
within one second**, tracked separately for each source/destination pair.
Timestamps exactly one window old expire before the next request is counted.
Echo replies, nonzero ICMP codes, and requests quoted inside ICMP errors do not
contribute to the window. Inactive pairs are removed as packets are processed.

Notifications have a **five-second cooldown** per rule/source/destination.
Requests still enter the window while notifications are suppressed. A new alert
after cooldown requires a new packet that meets the rule; cooldown expiry alone
does not generate an alert. Ctrl+C prints request, alert, and suppression totals.

To check the rule at a low traffic rate, temporarily set `icmp_rate.threshold`
to `3` and `icmp_rate.window_seconds` to `2.0`. Restart the IDS, wait for `READY`,
then send five pings at 0.5-second intervals from Kali:

```bash
ping -4 -n -c 5 -i 0.5 192.168.56.20
```

An alert should appear by the third captured request, provided those requests
arrive within the configured window. Wait at least five seconds, then send one
ordinary ping: the old burst has expired, so it should produce no new alert.
Restore the threshold to `100` and the window to `1.0` after this check.

## Saved alerts and run results

`results_dir` in `config.json` defaults to `results`. A relative path is resolved
from the configuration file's directory; an absolute path is also accepted.
Each startup creates a separate folder named with a UTC timestamp, and prints
its full path before `READY`. Earlier run folders are preserved.

Each line in `alerts.jsonl` is a complete JSON object containing `run_id`, a UTC
ISO timestamp, `rule`, `source`, `destination`, and `details`. ICMP details include
the observed request count, configured threshold, and window length. Alerts
are written and the file is closed after each notification, so they can be read
while capture is running. For example, in a second Debian terminal:

```bash
sudo tail -f results/<UTC-run-id>/alerts.jsonl
```

Replace `<UTC-run-id>` with the folder printed at startup. A normal run with no
alerts leaves an empty `alerts.jsonl`. Notifications suppressed by the cooldown
are counted in `summary.json` rather than written as additional alert lines.

Press Ctrl+C to save `summary.json`. It records start/end times, elapsed seconds,
packets processed, echo requests, alerts written, suppressed notifications,
and whether shutdown followed a handled error. Packet totals cover supported
packets delivered to the callback; they are not packet-loss measurements.
The original packet data is not stored by this logger; use `tcpdump` separately
when a PCAP is needed.

The IDS checks its output location before opening capture. If an alert cannot
be written during capture, it stops with an error and attempts to save the
summary. An abrupt termination, such as `kill -9` or VM power loss, may prevent
the final summary from being saved.

To verify logging in the lab, repeat the low-rate ICMP test above and check that
the new `alerts.jsonl` contains one alert line with the expected addresses and
threshold. After Ctrl+C, compare the alert and suppression counts in
`summary.json` with the console totals. Restore the normal rule settings before
collecting experiment results.

## TCP rules

`port_scan.threshold` defaults to 20 distinct destination ports and
`port_scan.window_seconds` to 10 seconds. Only TCP packets with SYN set and ACK
unset contribute. Each source/destination pair has its own window. Repeated
probes refresh a port's observation time without increasing the distinct count.
Observations exactly one window old expire. Alerts include the distinct count,
sorted ports, threshold, and window. Inactive observations expire as traffic
arrives; TCP scanning across multiple targets is not combined.

`tcp_flags.py` reports `TCP_FLAGS` with pattern `NULL` when all nine flag bits
are zero, or `XMAS` when FIN, PSH, and URG are set and SYN, ACK, and RST are unset.
ECE/CWR do not prevent a Xmas match. Details include the flag value and both
ports. NULL and Xmas share the same rule/source/destination cooldown, so wait
longer than five seconds between these two tests or start separate IDS runs.

## Four lab experiments

Use the isolated `HBIDS-Labs` network and the default configuration. Start a new
IDS process for each experiment and wait for `READY` before generating traffic.
Save each run's folder, Kali terminal output, and a PCAP. Stop the IDS with Ctrl+C
after traffic finishes. Repeat each experiment at least three times; tune
thresholds in preliminary trials and freeze them before collecting final data.

1. Normal baseline: leave the lab idle for 30 seconds, then run on Kali:

   ```bash
   ping -4 -n -c 60 -i 1 192.168.56.20
   ```

   Leave it idle another 30 seconds. Expect 60 echo requests if all arrive and
   zero alerts. Record any false alerts.

2. Port scan: run on Kali:

   ```bash
   sudo nmap -sS -Pn -n -p 1-50 --min-rate 20 --max-rate 50 192.168.56.20
   ```

   Expect `PORT_SCAN` after at least 20 distinct ports arrive within ten seconds.
   Closed ports still receive probes; an application server is unnecessary.

3. Excessive ICMP: run a bounded burst on Kali:

   ```bash
   sudo ping -4 -n -c 1000 -i 0.005 192.168.56.20
   ```

   This targets roughly 200 requests per second for five seconds. Expect
   `ICMP_RATE` when at least 100 requests are processed within one second.
   VM scheduling and capture loss can reduce the actual rate; inspect the PCAP
   and counts rather than assuming the requested rate was achieved.

4. TCP flags: run on Kali:

   ```bash
   sudo nmap -sN -Pn -n -p 1-10 --max-rate 20 192.168.56.20
   sleep 6
   sudo nmap -sX -Pn -n -p 1-10 --max-rate 20 192.168.56.20
   ```

   Expect `TCP_FLAGS` alerts containing `NULL` and `XMAS`. Nmap's port-state
   interpretation does not determine whether the IDS saw the probes.

To record evidence, after the IDS prints its run directory, start tcpdump in
another Debian terminal before starting Kali traffic:

```bash
sudo tcpdump -i enp0s3 -nn -U -w /actual/run/directory/traffic.pcap 'host 192.168.56.20 and (tcp or icmp)'
```

Replace the output directory with the path printed by the IDS. Stop tcpdump
with Ctrl+C after traffic finishes and retain its packet/drop statistics.
This PCAP includes requests and responses; the IDS filters incoming traffic.
Optionally inspect it using Wireshark or `tcpdump -nn -r traffic.pcap`.

For each run, record the configuration, tool versions, expected and observed
rules, alerts by rule, suppressed notifications, and packet counts. Record
IDS CPU and memory usage with `top -p PID` in another terminal, using the PID
shown by `pgrep -af ids.py`. Detection success is the fraction of suspicious
runs with the expected alert; false-alert rate comes from baseline runs.
Use PCAP timing for traffic evidence. Alert timestamps record notification
creation, not a measured end-to-end detection latency.

The summary includes `alerts_by_rule`, `suppressed_by_rule`, and
`protocol_counts` alongside total counts.

The probe types and timing options are documented in the
[Nmap scan reference](https://nmap.org/book/man-port-scanning-techniques.html),
[Nmap timing reference](https://nmap.org/book/man-performance.html), and
[ping manual](https://manpages.debian.org/trixie/iputils-ping/ping.8.en.html).

## Multiple-source verification

Detection accepts traffic from any source IP; Kali's address is not hardcoded
into a rule or capture filter. A source's alert cooldown cannot suppress alerts
from another source. Counts below threshold from separate sources are not added
together; each source/destination pair must meet its own threshold.

For a live demonstration, connect a second traffic-generating VM to HBIDS-Labs,
using an unused address such as `192.168.56.30`. Temporarily set the ICMP threshold
to 3 and its window to 2 seconds. Start a fresh IDS run and, from both source VMs,
run the five-request, 0.5-second-interval ping command shown earlier. Expect an
`ICMP_RATE` alert for each source, even when their traffic overlaps. Inspect the
`source` fields in `alerts.jsonl`, then restore the default threshold and window.
The offline multi-source integration test also checks independent port-scan and
TCP-flag alerts for two interleaved source addresses.

## Scope and limitations

This implementation analyzes IPv4 TCP and ICMP traffic visible on Debian's
configured interface and addressed to its protected IP. It does not block
traffic or monitor files, logins, other machines' unicast traffic, IPv6, or ARP.
The revised fourth experiment uses TCP flags in place of ARP anomalies.
It does not reconstruct TCP streams or reassemble fragmented IP traffic;
fragments without decoded TCP/ICMP headers are skipped. Counts represent
processed packets, not confirmed successful attacks. SYN scanning slower than
the configured window can evade this rule, and legitimate connections across
many ports may trigger it. Tracking uses in-memory time windows and is intended
for this small lab, without a fixed global memory cap for spoofed sources.

The earlier capture and ICMP milestone was verified in the live lab. The final
TCP rules and logging changes require the four live experiments above before
reporting final experimental results.

## Offline checks

With Scapy installed, run from the project directory without capture privileges:

```bash
python3 -m unittest discover -s tests -v
```

The tests are supporting verification; they do not need to be explained line by
line during a demonstration. Useful examples to present are ordinary traffic,
reaching a threshold, repeated probes to one port, expired observations, and
two sources triggering independent alerts.

These tests use synthetic packets, temporary output directories, and controlled
timestamps. The modular capture and ICMP rule were verified in the live lab;
the completed rules and persistent output should also be checked there.

Scapy's [capture documentation](https://scapy.readthedocs.io/en/latest/api/scapy.sendrecv.html)
describes the interface, filter, callback, and packet-storage options used here.
