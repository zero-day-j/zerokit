"""
Naive ROP-gadget scanner.

Scans the executable sections of an ELF for byte sequences ending in a
`ret` (0xC3) instruction, within a configurable look-back window. This is
a byte-pattern scanner, not a real disassembler: it will report some
false-positive "gadgets" that start mid-instruction. It is meant as a
quick, dependency-free triage tool; for precise gadget discovery use a
proper disassembler (capstone) or a dedicated tool (ROPgadget, ropper).

If `capstone` is installed, `disassemble_gadget` will give an actual
instruction-level view of the window so you can discard the misaligned
false positives yourself.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional

from . import elf as _elf

RET = 0xC3
PF_X = 0x1


@dataclass
class Gadget:
    vaddr: int
    raw: bytes

    def __str__(self) -> str:
        return f"0x{self.vaddr:x}: {self.raw.hex()}"


def _executable_segments(path: str):
    with open(path, "rb") as f:
        data = _elf._read_elf(f)
        for ph in data["program_headers"]:
            if ph["type"] == 1 and (ph["flags"] & PF_X):  # PT_LOAD + exec
                f.seek(ph["offset"])
                raw = f.read(ph["filesz"])
                yield ph["vaddr"], raw


def find_ret_gadgets(path: str, window: int = 6, limit: int = 200) -> List[Gadget]:
    """
    Return up to `limit` candidate gadgets: each is `window` bytes (or
    fewer, near the start of a segment) ending in a `ret` byte (0xC3),
    tagged with the virtual address of the gadget's first byte.
    """
    found: List[Gadget] = []
    for vaddr, raw in _executable_segments(path):
        for i, b in enumerate(raw):
            if b != RET:
                continue
            start = max(0, i - window + 1)
            chunk = raw[start:i + 1]
            found.append(Gadget(vaddr=vaddr + start, raw=chunk))
            if len(found) >= limit:
                return found
    return found


def disassemble_gadget(gadget: Gadget, bits: int = 64) -> Optional[str]:
    """
    Disassemble a candidate gadget's bytes with capstone, if installed.
    Returns None (and does not raise) if capstone is unavailable, so
    callers can degrade gracefully to the raw-hex view.
    """
    try:
        import capstone  # type: ignore
    except ImportError:
        return None

    mode = capstone.CS_MODE_64 if bits == 64 else capstone.CS_MODE_32
    md = capstone.Cs(capstone.CS_ARCH_X86, mode)
    lines = []
    for insn in md.disasm(gadget.raw, gadget.vaddr):
        lines.append(f"0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
    return "\n".join(lines) if lines else None
