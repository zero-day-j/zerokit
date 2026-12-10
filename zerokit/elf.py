"""
Minimal ELF parsing for binary security triage ("checksec"-style report).

Reimplements just enough of the ELF format (no pyelftools/capstone
dependency) to answer the questions a pwn player asks first about a
target binary:

  - PIE (position-independent executable)?
  - NX (non-executable stack)?
  - Stack canary present?
  - RELRO level (none / partial / full)?
  - Stripped of symbols?
  - Architecture / bitness?
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, asdict
from typing import BinaryIO, Optional

EI_NIDENT = 16

ET_EXEC = 2
ET_DYN = 3

PT_GNU_RELRO = 0x6474E552
PT_GNU_STACK = 0x6474E551
DT_BIND_NOW = 24
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1

PF_X = 0x1


@dataclass
class Checksec:
    path: str
    arch: str
    bits: int
    pie: bool
    nx: bool
    canary: Optional[bool]
    relro: str  # "none" | "partial" | "full"
    stripped: bool

    def as_dict(self) -> dict:
        return asdict(self)

    def __str__(self) -> str:
        def yn(v):
            if v is None:
                return "?"
            return "yes" if v else "no"

        return (
            f"{self.path}\n"
            f"  Arch:     {self.arch} ({self.bits}-bit)\n"
            f"  PIE:      {yn(self.pie)}\n"
            f"  NX:       {yn(self.nx)}\n"
            f"  Canary:   {yn(self.canary)}\n"
            f"  RELRO:    {self.relro}\n"
            f"  Stripped: {yn(self.stripped)}"
        )


_MACHINE_NAMES = {
    0x03: "x86",
    0x3E: "x86_64",
    0x28: "ARM",
    0xB7: "AArch64",
    0x08: "MIPS",
    0x14: "PowerPC",
    0xF3: "RISC-V",
}


def _read_elf(f: BinaryIO) -> dict:
    ident = f.read(EI_NIDENT)
    if ident[:4] != b"\x7fELF":
        raise ValueError("not an ELF file")

    ei_class = ident[4]  # 1 = 32-bit, 2 = 64-bit
    ei_data = ident[5]  # 1 = little-endian, 2 = big-endian
    endian = "<" if ei_data == 1 else ">"
    bits = 32 if ei_class == 1 else 64

    if bits == 32:
        e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, \
            e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = \
            struct.unpack(endian + "HHIIIIIHHHHHH", f.read(36))
    else:
        e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, \
            e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = \
            struct.unpack(endian + "HHIQQQIHHHHHH", f.read(48))

    program_headers = []
    f.seek(e_phoff)
    for _ in range(e_phnum):
        raw = f.read(e_phentsize)
        if bits == 32:
            p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = \
                struct.unpack(endian + "IIIIIIII", raw[:32])
        else:
            p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = \
                struct.unpack(endian + "IIQQQQQQ", raw[:56])
        program_headers.append(
            dict(type=p_type, offset=p_offset, vaddr=p_vaddr, filesz=p_filesz,
                 memsz=p_memsz, flags=p_flags)
        )

    section_headers = []
    f.seek(e_shoff)
    for _ in range(e_shnum):
        raw = f.read(e_shentsize)
        if bits == 32:
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, \
                sh_info, sh_addralign, sh_entsize = struct.unpack(endian + "IIIIIIIIII", raw[:40])
        else:
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, \
                sh_info, sh_addralign, sh_entsize = struct.unpack(endian + "IIQQQQIIQQ", raw[:64])
        section_headers.append(
            dict(name_off=sh_name, type=sh_type, offset=sh_offset, size=sh_size)
        )

    shstrtab = b""
    if e_shstrndx < len(section_headers):
        sh = section_headers[e_shstrndx]
        f.seek(sh["offset"])
        shstrtab = f.read(sh["size"])

    def sh_name(sh):
        end = shstrtab.find(b"\x00", sh["name_off"])
        return shstrtab[sh["name_off"]:end].decode(errors="replace")

    section_names = {sh_name(sh) for sh in section_headers}

    return dict(
        bits=bits, endian=endian, e_type=e_type, e_machine=e_machine,
        program_headers=program_headers, section_headers=section_headers,
        section_names=section_names,
    )


def checksec(path: str) -> Checksec:
    """Inspect an ELF binary and report common exploit-mitigation settings."""
    with open(path, "rb") as f:
        data = _read_elf(f)

    arch = _MACHINE_NAMES.get(data["e_machine"], f"unknown(0x{data['e_machine']:x})")
    pie = data["e_type"] == ET_DYN
    phs = data["program_headers"]

    nx = True
    for ph in phs:
        if ph["type"] == PT_GNU_STACK:
            nx = not bool(ph["flags"] & PF_X)
            break
    else:
        # No PT_GNU_STACK segment at all usually means an old/custom
        # binary; be conservative and report unknown-as-executable.
        nx = False

    relro = "none"
    has_relro_segment = any(ph["type"] == PT_GNU_RELRO for ph in phs)
    if has_relro_segment:
        relro = "partial"
        if "dynamic" in {n.lstrip(".") for n in data["section_names"]} or ".dynamic" in data["section_names"]:
            relro = "full" if _has_bind_now(path, data) else "partial"

    canary = _guess_canary(path)

    stripped = ".symtab" not in data["section_names"]

    return Checksec(
        path=path,
        arch=arch,
        bits=data["bits"],
        pie=pie,
        nx=nx,
        canary=canary,
        relro=relro,
        stripped=stripped,
    )


def _has_bind_now(path: str, data: dict) -> bool:
    """Best-effort check for BIND_NOW / full RELRO via the .dynamic section."""
    # Scan the dynamic segment's raw tag/value words for DT_FLAGS /
    # DT_FLAGS_1 / DT_BIND_NOW, which is good enough for a triage tool
    # (not a formal verifier).
    try:
        with open(path, "rb") as f:
            raw = f.read()
        return b"BIND_NOW" in raw or _scan_dynamic_bind_now(path, data)
    except OSError:
        return False


def _scan_dynamic_bind_now(path: str, data: dict) -> bool:
    bits = data["bits"]
    endian = data["endian"]
    entsize = 8 if bits == 32 else 16
    tag_fmt = endian + ("iI" if bits == 32 else "qQ")

    with open(path, "rb") as f:
        for ph in data["program_headers"]:
            if ph["type"] != 2:  # PT_DYNAMIC
                continue
            f.seek(ph["offset"])
            raw = f.read(ph["filesz"])
            for i in range(0, len(raw) - entsize + 1, entsize):
                tag, val = struct.unpack(tag_fmt, raw[i:i + entsize])
                if tag == DT_FLAGS and val & DF_BIND_NOW:
                    return True
                if tag == DT_FLAGS_1 and val & DF_1_NOW:
                    return True
                if tag == DT_BIND_NOW:
                    return True
    return False


def _guess_canary(path: str) -> Optional[bool]:
    """
    Heuristic stack-canary detection: look for the `__stack_chk_fail`
    symbol name string anywhere in the file. Not authoritative (symbols
    may be stripped while the canary is still present), hence Optional.
    """
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError:
        return None
    if b"__stack_chk_fail" in raw or b"__stack_chk_guard" in raw:
        return True
    return False
