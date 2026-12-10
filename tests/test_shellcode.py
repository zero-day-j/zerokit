import pytest

from zerokit import shellcode


def test_xor_roundtrip():
    data = b"the quick brown fox"
    key = b"\x13\x37"
    enc = shellcode.xor_encode(data, key)
    assert enc != data
    assert shellcode.xor_encode(enc, key) == data


def test_xor_requires_nonempty_key():
    with pytest.raises(ValueError):
        shellcode.xor_encode(b"data", b"")


def test_avoid_bytes_finds_working_key():
    data = bytes([0x00, 0x0a, 0x0d, 0x41])
    bad = b"\x00\x0a\x0d"
    key = shellcode.avoid_bytes(data, bad)
    encoded = shellcode.xor_encode(data, key)
    assert not any(b in bad for b in encoded)


def test_nop_sled_length_and_content():
    sled = shellcode.nop_sled(10)
    assert len(sled) == 10
    assert set(sled) == {0x90}


def test_nop_sled_custom_nop_non_divisible_length():
    sled = shellcode.nop_sled(7, nop=b"\x66\x90")
    assert len(sled) == 7


def test_execve_stub_is_nonempty_and_ends_in_syscall():
    assert shellcode.EXECVE_BIN_SH_X86_64.endswith(b"\x0f\x05")
    assert b"/bin//sh" in shellcode.EXECVE_BIN_SH_X86_64
