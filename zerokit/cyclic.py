"""
De Bruijn cyclic pattern generation and offset lookup.

Used to find the exact byte offset at which a buffer overflow overwrites
a saved register / return address, without guessing by hand.

Equivalent in purpose to pwntools' `cyclic` / `cyclic_find`, reimplemented
here with no external dependency.
"""
from __future__ import annotations

import string
from typing import Union

DEFAULT_ALPHABET = string.ascii_lowercase  # 26 symbols


def _de_bruijn(alphabet: str, n: int) -> "list[str]":
    """Generate a de Bruijn sequence B(k, n) over `alphabet` as a list of symbols."""
    k = len(alphabet)
    a = [0] * k * n
    sequence: list[str] = []

    def db(t: int, p: int) -> None:
        if t > n:
            if n % p == 0:
                sequence.extend(alphabet[a[j]] for j in range(1, p + 1))
        else:
            a[t] = a[t - p]
            db(t + 1, p)
            for j in range(a[t - p] + 1, k):
                a[t] = j
                db(t + 1, t)

    db(1, 1)
    return sequence


def cyclic(length: int, alphabet: str = DEFAULT_ALPHABET, n: int = 4) -> bytes:
    """
    Generate a cyclic (de Bruijn) pattern of the given byte length.

    Every substring of length `n` (default 4, matching a 32-bit register)
    occurs at most once, so a crash value can be mapped back to a unique
    offset with `cyclic_find`.
    """
    if length < 0:
        raise ValueError("length must be >= 0")
    seq = _de_bruijn(alphabet, n)
    out = bytearray()
    i = 0
    while len(out) < length:
        out.append(ord(seq[i % len(seq)]))
        i += 1
    return bytes(out[:length])


def cyclic_find(
    subseq: Union[bytes, str, int],
    alphabet: str = DEFAULT_ALPHABET,
    n: int = 4,
    period_limit: int = 1_000_000,
) -> int:
    """
    Find the offset of `subseq` inside the cyclic pattern that `cyclic`
    would generate, i.e. "where in my buffer did this crash value come from".

    `subseq` may be:
      - bytes/str of length `n` (e.g. b"aaab")
      - an int, interpreted as a little-endian 4-byte value by default
        (e.g. a value read out of EIP/RIP), using `n` bytes.
    """
    if isinstance(subseq, int):
        subseq = subseq.to_bytes(n, byteorder="little")
    elif isinstance(subseq, str):
        subseq = subseq.encode()

    if len(subseq) != n:
        raise ValueError(f"subseq must be exactly {n} bytes, got {len(subseq)}")

    pattern = cyclic(period_limit, alphabet, n)
    idx = pattern.find(subseq)
    return idx
