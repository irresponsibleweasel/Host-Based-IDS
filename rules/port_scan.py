"""Detect SYN probes to many distinct destination ports in a time window."""

from scapy.layers.inet import IP, TCP

SYN = 0x02
ACK = 0x10


class PortScanRule:
    def __init__(self, threshold, window_seconds):
        self.threshold = threshold
        self.window_seconds = window_seconds
        # (source IP, destination IP) -> {destination port: last seen time}.
        # Example: ("192.168.56.10", "192.168.56.20") -> {22: 4.1, 80: 4.5}
        # Other sources have their own port dictionaries.
        self.ports_by_address_pair = {}

    def remove_old_ports(self, now):
        """Remove expired ports and source/destination pairs with no ports left."""
        expiration_time = now - self.window_seconds
        for address_pair in list(self.ports_by_address_pair):
            last_seen_by_port = self.ports_by_address_pair[address_pair]
            for port in list(last_seen_by_port):
                if last_seen_by_port[port] <= expiration_time:
                    del last_seen_by_port[port]
            if not last_seen_by_port:
                del self.ports_by_address_pair[address_pair]

    def check(self, packet, now):
        """Update the distinct-port count and return an alert if it is high enough."""
        self.remove_old_ports(now)

        if not packet.haslayer(IP):
            return None
        ip_packet = packet[IP]
        tcp_packet = ip_packet.payload
        if not isinstance(tcp_packet, TCP):
            return None
        flags = int(tcp_packet.flags)
        syn_set = (flags & SYN) != 0
        ack_set = (flags & ACK) != 0
        if not syn_set or ack_set:
            return None

        address_pair = (ip_packet.src, ip_packet.dst)
        if address_pair not in self.ports_by_address_pair:
            self.ports_by_address_pair[address_pair] = {}
        last_seen_by_port = self.ports_by_address_pair[address_pair]
        # Retransmissions refresh a port's time without increasing its count.
        last_seen_by_port[int(tcp_packet.dport)] = now
        if len(last_seen_by_port) < self.threshold:
            return None

        return {
            "rule": "PORT_SCAN",
            "source": ip_packet.src,
            "destination": ip_packet.dst,
            "details": {
                "distinct_ports": len(last_seen_by_port),
                "ports": sorted(last_seen_by_port),
                "threshold": self.threshold,
                "window_seconds": self.window_seconds,
            },
        }
