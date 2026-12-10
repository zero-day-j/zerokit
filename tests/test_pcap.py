import struct

from zerokit import pcap


def _build_eth_ipv4_tcp_frame(src_ip, dst_ip, src_port, dst_port, payload):
    eth = b"\x00" * 6 + b"\x11" * 6 + b"\x08\x00"  # dst mac, src mac, ethertype IPv4

    ihl = 5
    total_len = 20 + 20 + len(payload)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        (4 << 4) | ihl,  # version/IHL
        0,               # DSCP/ECN
        total_len,
        0,                # identification
        0,                # flags/fragment offset
        64,               # TTL
        6,                # protocol = TCP
        0,                # checksum (unchecked by our parser)
        bytes(int(o) for o in src_ip.split(".")),
        bytes(int(o) for o in dst_ip.split(".")),
    )

    data_offset = 5  # no TCP options
    tcp_header = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        0,  # seq
        0,  # ack
        data_offset << 4,
        0,  # flags
        65535,  # window
        0,  # checksum
        0,  # urgent pointer
    )

    return eth + ip_header + tcp_header + payload


def _write_pcap(path, frames):
    with open(path, "wb") as f:
        # global header: magic, version 2.4, zero timezone/sigfigs,
        # snaplen 65535, linktype 1 (Ethernet)
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, frame in enumerate(frames):
            f.write(struct.pack("<IIII", 1000 + i, 0, len(frame), len(frame)))
            f.write(frame)


def test_read_pcap_parses_tcp_packet(tmp_path):
    frame = _build_eth_ipv4_tcp_frame("10.0.0.1", "10.0.0.2", 12345, 80, b"GET / HTTP/1.0\r\n\r\n")
    path = tmp_path / "sample.pcap"
    _write_pcap(str(path), [frame])

    packets = pcap.summarize(str(path))
    assert len(packets) == 1
    pkt = packets[0]
    assert pkt.src_ip == "10.0.0.1"
    assert pkt.dst_ip == "10.0.0.2"
    assert pkt.src_port == 12345
    assert pkt.dst_port == 80
    assert pkt.protocol == "TCP"
    assert pkt.payload.startswith(b"GET / HTTP/1.0")
    assert pkt.timestamp == 1000.0


def test_read_pcap_respects_limit(tmp_path):
    frames = [
        _build_eth_ipv4_tcp_frame("10.0.0.1", "10.0.0.2", 1111, 80, b"a")
        for _ in range(5)
    ]
    path = tmp_path / "sample.pcap"
    _write_pcap(str(path), frames)

    packets = pcap.summarize(str(path), limit=2)
    assert len(packets) == 2


def test_bad_magic_raises(tmp_path):
    path = tmp_path / "not_a_pcap.bin"
    path.write_bytes(b"\x00" * 24)
    try:
        list(pcap.read_pcap(str(path)))
        assert False, "expected ValueError"
    except ValueError:
        pass
