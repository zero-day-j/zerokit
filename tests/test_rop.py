from zerokit import rop


def test_pack_default_8_byte_little_endian():
    assert rop.pack(0x4142434445464748) == bytes.fromhex("48474645" "44434241")


def test_build_chain_concatenates_in_order():
    chain = rop.build_chain([0x1, 0x2])
    assert chain == (1).to_bytes(8, "little") + (2).to_bytes(8, "little")


def test_libc_base_and_symbol_addr_roundtrip():
    libc_base = 0x7f0000000000
    offset = 0x1234
    leaked = libc_base + offset
    computed_base = rop.libc_base_from_leak(leaked, offset)
    assert computed_base == libc_base
    assert rop.symbol_addr(computed_base, offset) == leaked


def test_ret2libc_chain_layout():
    chain = rop.ret2libc_chain(
        pop_rdi_ret=0x401234,
        bin_sh_addr=0x401337,
        system_addr=0x7fffdeadbeef,
        pad_before=8,
    )
    assert chain[:8] == b"A" * 8
    assert chain[8:16] == (0x401234).to_bytes(8, "little")
    assert chain[16:24] == (0x401337).to_bytes(8, "little")
    assert chain[24:32] == (0x7fffdeadbeef).to_bytes(8, "little")
