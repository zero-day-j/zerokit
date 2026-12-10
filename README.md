# zerokit

```
"Und3r5t4nd th3 4b5tr4ct10n, th3n l00k und3rn34th 1t."
```

A small, dependency-light CTF pwn / exploit-dev toolkit. No pwntools,
no capstone, no pyelftools required for the core features — just the
Python standard library, so it drops into a minimal CTF jail, container,
or grading VM without a pip install.

**Scope:** built for CTF competitions, pwn labs, and binaries/systems you
are explicitly authorized to test — your own targets, a lab VM, or a CTF
challenge. Not a weaponized delivery tool; it builds payload *bytes* for
you to send with your own harness (pwntools, pwncat, a raw socket, a
local pipe, etc).

## Features

| Module        | Purpose |
|---------------|---------|
| `cyclic`      | De Bruijn pattern generation + offset lookup, à la pwntools `cyclic`/`cyclic_find` |
| `elf`         | Minimal ELF parser → `checksec`-style report (PIE, NX, canary, RELRO, stripped) |
| `fmtstr`      | Format-string offset probe payloads + leak parsing |
| `gadgets`     | Naive byte-pattern ROP-gadget scanner (optional capstone-backed disassembly) |
| `shellcode`   | XOR encode/decode, bad-byte-avoiding key search, NOP sleds, textbook `execve("/bin/sh")` stub |
| `rop`         | Pack ROP chains, ret2libc base/symbol offset math |

## Install

```bash
pip install -e .
# optional, for instruction-level gadget disassembly:
pip install -e ".[disasm]"
```

## CLI

```bash
# find the offset at which a 400-byte cyclic pattern overflows into EIP/RIP
zerokit cyclic 400 > pattern.txt
zerokit cyclic-find 0x61616161

# binary security triage
zerokit checksec ./chall

# scan for candidate ROP gadgets ending in `ret`
zerokit gadgets ./chall --limit 50

# build a %N$p format-string offset probe
zerokit fmtprobe --max-args 12

# XOR-encode a payload (e.g. to dodge a bad byte on the wire)
zerokit xor "hello" 2a
```

## Library

```python
from zerokit import cyclic, elf, rop

pattern = cyclic.cyclic(200)
offset = cyclic.cyclic_find(0x61616161)

report = elf.checksec("./chall")
print(report)  # PIE/NX/canary/RELRO/stripped

chain = rop.ret2libc_chain(pop_rdi_ret=0x401234, bin_sh_addr=0x401337, system_addr=0x7fff0000beef)
```

## Why these choices

- **Zero required dependencies** — the core (`cyclic`, `elf`, `fmtstr`,
  `rop`, naive `gadgets`) is pure stdlib so it works in restricted CTF
  environments. `capstone` is optional, only improving gadget output.
- **Hand-rolled ELF parsing** rather than pyelftools, so `checksec` has
  no install step and stays auditable in one file.
- **Payload builders, not a C2/delivery framework** — this project ends
  at "here are the bytes"; sending them to a target is left to the
  reader's own harness, by design.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

## Disclaimer

For authorized security research, CTF play, and defensive hardening
work only. Do not use against systems you do not own or do not have
explicit written permission to test.

## License

MIT — see [LICENSE](LICENSE).
