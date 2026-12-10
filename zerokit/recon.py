"""
Lightweight network recon helpers: TCP connect-scan + banner grabbing.

These use only `socket` from the standard library (no raw sockets, no
SYN scanning) — a plain TCP connect scan, the same technique `nmap -sT`
uses, just slower and simpler. Intended for scanning hosts you own or
are explicitly authorized to test (a CTF target box, your own lab VM).

This module performs real network I/O when called — unlike the rest of
zerokit, which only builds payload bytes.
"""
from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Iterable, List, Optional

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1723, 3306, 3389, 5900, 8000, 8080, 8443,
]


@dataclass
class PortResult:
    port: int
    open: bool
    banner: Optional[str] = None

    def __str__(self) -> str:
        if not self.open:
            return f"{self.port}/tcp closed"
        suffix = f" -- {self.banner}" if self.banner else ""
        return f"{self.port}/tcp open{suffix}"


def _probe(host: str, port: int, timeout: float, grab_banner: bool) -> PortResult:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            banner = None
            if grab_banner:
                try:
                    sock.settimeout(timeout)
                    data = sock.recv(256)
                    if data:
                        banner = data.decode(errors="replace").strip()
                except OSError:
                    pass
            return PortResult(port=port, open=True, banner=banner)
    except OSError:
        return PortResult(port=port, open=False)


def scan(
    host: str,
    ports: Optional[Iterable[int]] = None,
    timeout: float = 1.0,
    grab_banner: bool = True,
    max_workers: int = 50,
) -> List[PortResult]:
    """
    TCP connect-scan `host` across `ports` (default: a common-ports list),
    optionally grabbing whatever the service sends first (a cheap banner
    grab -- works well for FTP/SSH/SMTP, less so for silent protocols).

    Returns results for open ports only, sorted by port number.
    """
    port_list = list(ports) if ports is not None else COMMON_PORTS
    results: List[PortResult] = []

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {
            pool.submit(_probe, host, port, timeout, grab_banner): port
            for port in port_list
        }
        for fut in as_completed(futures):
            res = fut.result()
            if res.open:
                results.append(res)

    return sorted(results, key=lambda r: r.port)


def port_range(start: int, end: int) -> List[int]:
    """Convenience helper: inclusive port range as a list."""
    return list(range(start, end + 1))
