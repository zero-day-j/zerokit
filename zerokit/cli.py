"""Command-line entry point for zerokit."""
from __future__ import annotations

import argparse
import sys

from . import cyclic as _cyclic
from . import diffing as _diffing
from . import elf as _elf
from . import exploit_template as _exploit_template
from . import fmtstr as _fmtstr
from . import gadgets as _gadgets
from . import pcap as _pcap
from . import recon as _recon
from . import shellcode as _shellcode


def _cmd_cyclic(args: argparse.Namespace) -> int:
    pattern = _cyclic.cyclic(args.length, n=args.n)
    sys.stdout.buffer.write(pattern)
    if sys.stdout.isatty():
        print()
    return 0


def _cmd_cyclic_find(args: argparse.Namespace) -> int:
    value = args.value
    if value.lower().startswith("0x"):
        value = int(value, 16)
    offset = _cyclic.cyclic_find(value, n=args.n)
    if offset == -1:
        print("not found in pattern", file=sys.stderr)
        return 1
    print(offset)
    return 0


def _cmd_checksec(args: argparse.Namespace) -> int:
    report = _elf.checksec(args.binary)
    print(report)
    return 0


def _cmd_gadgets(args: argparse.Namespace) -> int:
    found = _gadgets.find_ret_gadgets(args.binary, window=args.window, limit=args.limit)
    for g in found:
        print(g)
    print(f"\n{len(found)} candidate gadget(s)", file=sys.stderr)
    return 0


def _cmd_fmtprobe(args: argparse.Namespace) -> int:
    payload = _fmtstr.offset_probe(max_args=args.max_args, marker=args.marker.encode())
    sys.stdout.buffer.write(payload)
    if sys.stdout.isatty():
        print()
    return 0


def _cmd_xor(args: argparse.Namespace) -> int:
    data = sys.stdin.buffer.read() if args.data == "-" else args.data.encode()
    key = bytes.fromhex(args.key)
    sys.stdout.buffer.write(_shellcode.xor_encode(data, key))
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    ports = _recon.port_range(args.start, args.end) if args.range else None
    results = _recon.scan(args.host, ports=ports, timeout=args.timeout)
    if not results:
        print("no open ports found", file=sys.stderr)
        return 1
    for r in results:
        print(r)
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    regions = _diffing.diff_files(args.file_a, args.file_b, min_gap=args.min_gap)
    if not regions:
        print("files are identical", file=sys.stderr)
        return 0
    for r in regions:
        print(r)
    print(f"\n{len(regions)} differing region(s)", file=sys.stderr)
    return 0


def _cmd_pcap(args: argparse.Namespace) -> int:
    count = 0
    for pkt in _pcap.read_pcap(args.file):
        print(pkt)
        count += 1
        if args.limit and count >= args.limit:
            break
    return 0


def _cmd_scaffold(args: argparse.Namespace) -> int:
    _exploit_template.write(args.out, binary=args.binary, host=args.host, port=args.port)
    print(f"wrote {args.out}", file=sys.stderr)
    return 0


def _cmd_shellcode(args: argparse.Namespace) -> int:
    stubs = {
        "execve-x86_64": _shellcode.EXECVE_BIN_SH_X86_64,
        "execve-x86": _shellcode.EXECVE_BIN_SH_X86,
    }
    if args.name == "revshell-x86_64":
        if not args.ip or not args.port:
            print("revshell-x86_64 requires --ip and --port", file=sys.stderr)
            return 1
        data = _shellcode.reverse_shell_x86_64(args.ip, args.port)
    else:
        data = stubs[args.name]
    sys.stdout.buffer.write(data)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="zerokit", description="CTF pwn/exploit-dev helper toolkit")
    sub = p.add_subparsers(dest="command", required=True)

    c = sub.add_parser("cyclic", help="generate a de Bruijn cyclic pattern")
    c.add_argument("length", type=int)
    c.add_argument("-n", type=int, default=4, help="sub-pattern length (default: 4)")
    c.set_defaults(func=_cmd_cyclic)

    cf = sub.add_parser("cyclic-find", help="find the offset of a crash value in the cyclic pattern")
    cf.add_argument("value", help="e.g. 0x61616162 or aaab")
    cf.add_argument("-n", type=int, default=4)
    cf.set_defaults(func=_cmd_cyclic_find)

    cs = sub.add_parser("checksec", help="report ELF security mitigations (PIE/NX/canary/RELRO)")
    cs.add_argument("binary")
    cs.set_defaults(func=_cmd_checksec)

    g = sub.add_parser("gadgets", help="scan an ELF for candidate ret-ending gadgets")
    g.add_argument("binary")
    g.add_argument("--window", type=int, default=6)
    g.add_argument("--limit", type=int, default=200)
    g.set_defaults(func=_cmd_gadgets)

    fp = sub.add_parser("fmtprobe", help="build a %%N$p format-string offset probe payload")
    fp.add_argument("--max-args", type=int, default=20, dest="max_args")
    fp.add_argument("--marker", default="AAAA")
    fp.set_defaults(func=_cmd_fmtprobe)

    x = sub.add_parser("xor", help="XOR-encode data with a hex key")
    x.add_argument("data", help="literal string, or '-' to read bytes from stdin")
    x.add_argument("key", help="hex-encoded key, e.g. 2a")
    x.set_defaults(func=_cmd_xor)

    sc = sub.add_parser("scan", help="TCP connect-scan a host you are authorized to test")
    sc.add_argument("host")
    sc.add_argument("--range", nargs=2, type=int, metavar=("START", "END"),
                     help="scan an inclusive port range instead of the common-ports list")
    sc.add_argument("--timeout", type=float, default=1.0)
    sc.set_defaults(func=_cmd_scan)

    df = sub.add_parser("diff", help="byte-level diff of two binaries (patch diffing)")
    df.add_argument("file_a")
    df.add_argument("file_b")
    df.add_argument("--min-gap", type=int, default=4, dest="min_gap")
    df.set_defaults(func=_cmd_diff)

    pc = sub.add_parser("pcap", help="dump packets from a classic pcap capture file")
    pc.add_argument("file")
    pc.add_argument("--limit", type=int, default=0)
    pc.set_defaults(func=_cmd_pcap)

    sk = sub.add_parser("scaffold", help="write a pwntools exploit-script skeleton")
    sk.add_argument("out")
    sk.add_argument("--binary", default="./chall")
    sk.add_argument("--host", default="localhost")
    sk.add_argument("--port", type=int, default=1337)
    sk.set_defaults(func=_cmd_scaffold)

    shc = sub.add_parser("shellcode", help="emit a known teaching shellcode stub")
    shc.add_argument("name", choices=["execve-x86_64", "execve-x86", "revshell-x86_64"])
    shc.add_argument("--ip", help="required for revshell-x86_64")
    shc.add_argument("--port", type=int, help="required for revshell-x86_64")
    shc.set_defaults(func=_cmd_shellcode)

    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
