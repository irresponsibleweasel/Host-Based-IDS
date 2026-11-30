"""Detect excessive IPv4 ICMP echo requests using a sliding time window."""

from collections import deque

from scapy.layers.inet import ICMP, IP


class ICMPRateRule:
    """Keep a separate request window for each source/destination pair."""

    def __init__(self, threshold, window_seconds):
        # Settings are validated by load_config() before this rule is created.
        self.threshold = threshold
        self.window_seconds = window_seconds
        # (source IP, destination IP) -> queue of recent request times.
        # Example: ("192.168.56.10", "192.168.56.20") -> deque([4.1, 4.5])
        # A second source gets a separate queue. Times are elapsed seconds.
        self.request_times_by_address_pair = {}

    def remove_old_requests(self, now):
        """Remove timestamps outside the window, then remove empty pairs."""
        expiration_time = now - self.window_seconds

        # Example: with a 1-second window at time 5.0, remove times <= 4.0.
        # Also remove empty pairs so inactive sources do not stay in memory.
        for address_pair in list(self.request_times_by_address_pair):
            request_times = self.request_times_by_address_pair[address_pair]
            while request_times and request_times[0] <= expiration_time:
                request_times.popleft()
            if not request_times:
                del self.request_times_by_address_pair[address_pair]

    def check(self, packet, now):
        """Remove old requests, count this request, and compare to the threshold."""
        self.remove_old_requests(now)

        if not packet.haslayer(IP):
            return None

        ip_packet = packet[IP]
        icmp_packet = ip_packet.payload
        # Checking the direct payload excludes quoted requests in ICMP errors.
        if not isinstance(icmp_packet, ICMP):
            return None
        if icmp_packet.type != 8 or icmp_packet.code != 0:
            return None

        address_pair = (ip_packet.src, ip_packet.dst)
        if address_pair not in self.request_times_by_address_pair:
            self.request_times_by_address_pair[address_pair] = deque()

        request_times = self.request_times_by_address_pair[address_pair]
        # Add at the back. remove_old_requests() removes from the front.
        request_times.append(now)
        if len(request_times) < self.threshold:
            return None

        # Cooldown and console/file output belong to ids.py, not this rule.
        return {
            "rule": "ICMP_RATE",
            "source": ip_packet.src,
            "destination": ip_packet.dst,
            "details": {
                "requests": len(request_times),
                "threshold": self.threshold,
                "window_seconds": self.window_seconds,
            },
        }
