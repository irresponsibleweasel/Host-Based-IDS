"""Identify NULL and Xmas TCP flag patterns without keeping packet state."""

from scapy.layers.inet import IP, TCP

# Each TCP flag occupies one bit in the flags field.
FIN = 0x01
SYN = 0x02
RST = 0x04
PSH = 0x08
ACK = 0x10
URG = 0x20


class TCPFlagsRule:
    def check(self, packet, now):
        """Use the common rule interface; this rule does not need now."""
        if not packet.haslayer(IP):
            return None
        ip_packet = packet[IP]
        tcp_packet = ip_packet.payload
        if not isinstance(tcp_packet, TCP):
            return None

        flags = int(tcp_packet.flags)
        fin_set = (flags & FIN) != 0
        syn_set = (flags & SYN) != 0
        rst_set = (flags & RST) != 0
        psh_set = (flags & PSH) != 0
        ack_set = (flags & ACK) != 0
        urg_set = (flags & URG) != 0

        xmas_flags_present = fin_set and psh_set and urg_set
        connection_flags_present = syn_set or rst_set or ack_set

        if flags == 0:
            pattern = "NULL"
        elif xmas_flags_present and not connection_flags_present:
            # FIN, PSH, URG set; SYN, RST, ACK unset. ECE/CWR may be set.
            pattern = "XMAS"
        else:
            return None

        return {
            "rule": "TCP_FLAGS",
            "source": ip_packet.src,
            "destination": ip_packet.dst,
            "details": {
                "pattern": pattern,
                "flags": str(tcp_packet.flags),
                "flags_value": flags,
                "source_port": int(tcp_packet.sport),
                "destination_port": int(tcp_packet.dport),
            },
        }
