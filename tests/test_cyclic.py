from zerokit import cyclic


def test_cyclic_length():
    assert len(cyclic.cyclic(0)) == 0
    assert len(cyclic.cyclic(37)) == 37
    assert len(cyclic.cyclic(1000)) == 1000


def test_cyclic_is_unique_within_window():
    pattern = cyclic.cyclic(5000, n=4)
    seen = set()
    for i in range(len(pattern) - 3):
        chunk = pattern[i:i + 4]
        assert chunk not in seen, f"duplicate 4-byte window at offset {i}"
        seen.add(chunk)


def test_cyclic_find_roundtrip_bytes():
    pattern = cyclic.cyclic(2000)
    for offset in (0, 1, 50, 777, 1996):
        chunk = pattern[offset:offset + 4]
        assert cyclic.cyclic_find(chunk) == offset


def test_cyclic_find_roundtrip_int():
    pattern = cyclic.cyclic(2000)
    offset = 123
    chunk = pattern[offset:offset + 4]
    value = int.from_bytes(chunk, "little")
    assert cyclic.cyclic_find(value) == offset


def test_cyclic_find_not_present():
    # four bytes that cannot occur because this pattern only uses
    # ascii_lowercase symbols
    assert cyclic.cyclic_find(b"\x00\x00\x00\x00") == -1
