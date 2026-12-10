"""
Binary diffing helpers: the "patch diffing" step of n-day vulnerability
research -- given a patched and an unpatched binary (e.g. two versions
of the same vendor update), find the byte ranges that changed so you
know where to point a disassembler.

This is a byte-level diff, not an instruction-aware/structural diff like
BinDiff or Diaphora -- it won't survive the binary being relinked with
shifted offsets. For that, reach for a dedicated function-matching tool.
It's useful as a fast first pass, especially on two builds that only
differ by a small patch.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import List


@dataclass
class DiffRegion:
    offset: int
    old: bytes
    new: bytes

    @property
    def length(self) -> int:
        return max(len(self.old), len(self.new))

    def __str__(self) -> str:
        return (
            f"0x{self.offset:x} ({self.length} bytes): "
            f"{self.old.hex()} -> {self.new.hex()}"
        )


def diff_bytes(a: bytes, b: bytes, min_gap: int = 4) -> List[DiffRegion]:
    """
    Compare two byte strings and return contiguous changed regions.

    Differences separated by fewer than `min_gap` matching bytes are
    merged into a single region, so a cluster of small edits (common
    after a compiler re-emits a function) shows up as one region instead
    of dozens of 1-byte diffs.
    """
    n = min(len(a), len(b))
    diff_positions = [i for i in range(n) if a[i] != b[i]]

    # Trailing length mismatch counts as differing too.
    if len(a) != len(b):
        diff_positions.extend(range(n, max(len(a), len(b))))

    if not diff_positions:
        return []

    regions: List[DiffRegion] = []
    start = diff_positions[0]
    prev = start

    def flush(s: int, e: int) -> None:
        regions.append(DiffRegion(offset=s, old=a[s:e + 1], new=b[s:e + 1]))

    for pos in diff_positions[1:]:
        if pos - prev > min_gap:
            flush(start, prev)
            start = pos
        prev = pos
    flush(start, prev)

    return regions


def diff_files(path_a: str, path_b: str, min_gap: int = 4) -> List[DiffRegion]:
    """Same as `diff_bytes`, reading both inputs from disk."""
    with open(path_a, "rb") as fa, open(path_b, "rb") as fb:
        return diff_bytes(fa.read(), fb.read(), min_gap=min_gap)
