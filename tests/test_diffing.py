from zerokit import diffing


def test_no_diff_on_identical_input():
    data = b"\x90\x90\x90\xc3"
    assert diffing.diff_bytes(data, data) == []


def test_single_region_detected():
    a = b"\x00" * 10
    b = b"\x00" * 4 + b"\xff\xff" + b"\x00" * 4
    regions = diffing.diff_bytes(a, b)
    assert len(regions) == 1
    r = regions[0]
    assert r.offset == 4
    assert r.old == b"\x00\x00"
    assert r.new == b"\xff\xff"


def test_nearby_diffs_merge_within_min_gap():
    a = bytearray(20)
    b = bytearray(20)
    b[2] = 0xAA
    b[5] = 0xBB  # 3 bytes away from previous diff
    regions = diffing.diff_bytes(bytes(a), bytes(b), min_gap=4)
    assert len(regions) == 1


def test_far_apart_diffs_stay_separate():
    a = bytearray(20)
    b = bytearray(20)
    b[0] = 0xAA
    b[19] = 0xBB
    regions = diffing.diff_bytes(bytes(a), bytes(b), min_gap=4)
    assert len(regions) == 2


def test_length_mismatch_counts_as_diff():
    a = b"\x01\x02\x03"
    b = b"\x01\x02\x03\x04\x05"
    regions = diffing.diff_bytes(a, b)
    assert len(regions) == 1
    assert regions[0].new.endswith(b"\x04\x05")


def test_diff_files(tmp_path):
    fa = tmp_path / "a.bin"
    fb = tmp_path / "b.bin"
    fa.write_bytes(b"\x00\x00\x00\x00")
    fb.write_bytes(b"\x00\x00\xff\x00")
    regions = diffing.diff_files(str(fa), str(fb))
    assert len(regions) == 1
    assert regions[0].offset == 2
