"""Command-line entry point for zerokit."""
from __future__ import annotations

import argparse
import sys

from . import cyclic as _cyclic
from . import elf as _elf
from . import fmtstr as _fmtstr
from . import gadgets as _gadgets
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

    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
