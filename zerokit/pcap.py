"""
Minimal, dependency-free classic-pcap (libpcap) file reader.

Not a full protocol stack -- it parses the pcap global header and frame
headers, and does a best-effort Ethernet/IPv4/TCP+UDP header decode so
you can pull source/destination/ports/payload out of a capture for CTF
forensics/network challenges without installing scapy or dpkt.

For anything beyond basic header fields (IPv6, VLAN tags, fragmented
packets, pcapng), reach for scapy/dpkt/tshark -- this module intentionally
stays small.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Iterator, Optional

PCAP_MAGIC_LE = 0xA1B2C3D4
PCAP_MAGIC_LE_NS = 0xA1B23C4D


@dataclass
class Packet:
    timestamp: float
    raw: bytes
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None  # "TCP" | "UDP" | "OTHER"
    payload: bytes = b""

    def __str__(self) -> str:
        if self.src_ip:
            where = f"{self.src_ip}:{self.src_port} -> {self.dst_ip}:{self.dst_port} [{self.protocol}]"
        else:
            where = "(non-IPv4/unparsed)"
        return f"t={self.timestamp:.6f} len={len(self.raw)} {where} payload={len(self.payload)}B"


def _ipv4_str(raw4: bytes) -> str:
    return ".".join(str(b) for b in raw4)


def _parse_ethernet_ipv4(raw: bytes) -> Packet:
    pkt = Packet(timestamp=0.0, raw=raw)
    if len(raw) < 14:
        return pkt

    eth_type = struct.unpack(">H", raw[12:14])[0]
    if eth_type != 0x0800:  # not IPv4
        return pkt

    ip_start = 14
    if len(raw) < ip_start + 20:
        return pkt

    ver_ihl = raw[ip_start]
    ihl = (ver_ihl & 0x0F) * 4
    proto = raw[ip_start + 9]
    src_ip = _ipv4_str(raw[ip_start + 12:ip_start + 16])
    dst_ip = _ipv4_str(raw[ip_start + 16:ip_start + 20])

    pkt.src_ip = src_ip
    pkt.dst_ip = dst_ip

    l4_start = ip_start + ihl
    if proto == 6 and len(raw) >= l4_start + 20:  # TCP
        src_port, dst_port = struct.unpack(">HH", raw[l4_start:l4_start + 4])
        data_offset = ((raw[l4_start + 12] >> 4) & 0x0F) * 4
        pkt.protocol = "TCP"
        pkt.src_port = src_port
        pkt.dst_port = dst_port
        pkt.payload = raw[l4_start + data_offset:]
    elif proto == 17 and len(raw) >= l4_start + 8:  # UDP
        src_port, dst_port = struct.unpack(">HH", raw[l4_start:l4_start + 4])
        pkt.protocol = "UDP"
        pkt.src_port = src_port
        pkt.dst_port = dst_port
        pkt.payload = raw[l4_start + 8:]
    else:
        pkt.protocol = "OTHER"
        pkt.payload = raw[l4_start:]

    return pkt


def read_pcap(path: str) -> Iterator[Packet]:
    """
    Yield `Packet`s from a classic (non-pcapng) pcap file, decoding
    Ethernet/IPv4/TCP/UDP headers where present.
    """
    with open(path, "rb") as f:
        header = f.read(24)
        if len(header) < 24:
            return
        magic = struct.unpack("<I", header[:4])[0]
        if magic not in (PCAP_MAGIC_LE, PCAP_MAGIC_LE_NS):
            raise ValueError("not a classic little-endian pcap file (magic mismatch)")
        ns_resolution = magic == PCAP_MAGIC_LE_NS

        while True:
            rec_header = f.read(16)
            if len(rec_header) < 16:
                break
            ts_sec, ts_frac, incl_len, _orig_len = struct.unpack("<IIII", rec_header)
            frac_divisor = 1_000_000_000 if ns_resolution else 1_000_000
            timestamp = ts_sec + ts_frac / frac_divisor

            data = f.read(incl_len)
            if len(data) < incl_len:
                break

            pkt = _parse_ethernet_ipv4(data)
            pkt.timestamp = timestamp
            yield pkt


def summarize(path: str, limit: Optional[int] = None) -> list:
    """Convenience wrapper: return up to `limit` parsed packets as a list."""
    out = []
    for i, pkt in enumerate(read_pcap(path)):
        if limit is not None and i >= limit:
            break
        out.append(pkt)
    return out
