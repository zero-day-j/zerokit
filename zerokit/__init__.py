"""
zerokit - a small, dependency-light CTF pwn/exploit-dev toolkit.

Educational / CTF use: offset finding, binary security triage ("checksec"),
format-string helpers, naive ROP-gadget scanning, and shellcode encoding.

Intended for authorized contexts: CTF competitions, pwn labs, and binaries
you are explicitly permitted to test (your own, a lab VM, or a CTF target).
"""

__version__ = "0.2.0"

from . import (  # noqa: F401
    cyclic,
    diffing,
    elf,
    exploit_template,
    fmtstr,
    gadgets,
    pcap,
    recon,
    rop,
    shellcode,
)
