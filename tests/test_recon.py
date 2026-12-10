import socket
import threading

from zerokit import recon


def _start_server(banner=b"hello\r\n"):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def accept_loop():
        try:
            while True:
                conn, _ = srv.accept()
                conn.sendall(banner)
                conn.close()
        except OSError:
            pass

    t = threading.Thread(target=accept_loop, daemon=True)
    t.start()
    return srv, port


def test_scan_finds_open_port_and_banner():
    srv, port = _start_server(banner=b"ssh-banner\r\n")
    try:
        results = recon.scan("127.0.0.1", ports=[port], timeout=0.5)
        assert len(results) == 1
        assert results[0].port == port
        assert results[0].open is True
        assert results[0].banner == "ssh-banner"
    finally:
        srv.close()


def test_scan_skips_closed_port():
    # bind+close to get a port very likely free, then scan it
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    closed_port = probe.getsockname()[1]
    probe.close()

    results = recon.scan("127.0.0.1", ports=[closed_port], timeout=0.3)
    assert results == []


def test_port_range():
    assert recon.port_range(10, 13) == [10, 11, 12, 13]
