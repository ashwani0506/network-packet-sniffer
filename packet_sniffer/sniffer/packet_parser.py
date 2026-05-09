"""Helpers for converting Scapy packets into GUI-friendly records."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Optional

from scapy.layers.inet import ICMP, IP, TCP, UDP


@dataclass(frozen=True)
class PacketRecord:
    """A simplified packet representation used by the GUI and exporters."""

    timestamp: str
    source_ip: str
    destination_ip: str
    protocol: str
    length: int

    def as_row(self) -> tuple[str, str, str, str, str]:
        """Return values in the same order as the dashboard table columns."""
        return (
            self.timestamp,
            self.source_ip,
            self.destination_ip,
            self.protocol,
            str(self.length),
        )


class PacketParser:
    """Parse supported network packets captured by Scapy."""

    SUPPORTED_PROTOCOLS = ("TCP", "UDP", "ICMP")

    @staticmethod
    def parse(packet) -> Optional[PacketRecord]:
        """Return a PacketRecord for TCP, UDP, or ICMP packets.

        Unsupported packets are ignored by returning None. Keeping this logic
        separate from capture makes it easier for beginners to test and extend.
        """
        if IP not in packet:
            return None

        protocol = PacketParser._detect_protocol(packet)
        if protocol is None:
            return None

        ip_layer = packet[IP]
        return PacketRecord(
            timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            source_ip=ip_layer.src,
            destination_ip=ip_layer.dst,
            protocol=protocol,
            length=len(packet),
        )

    @staticmethod
    def _detect_protocol(packet) -> Optional[str]:
        """Identify the supported protocol carried by a packet."""
        if TCP in packet:
            return "TCP"
        if UDP in packet:
            return "UDP"
        if ICMP in packet:
            return "ICMP"
        return None
