import os

from zerokit import gadgets

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")
BINARY = os.path.join(FIXTURES, "sample_noprotect")


def test_find_ret_gadgets_returns_results():
    found = gadgets.find_ret_gadgets(BINARY, limit=50)
    assert len(found) > 0
    for g in found:
        assert g.raw.endswith(b"\xc3")
        assert g.vaddr > 0


def test_find_ret_gadgets_respects_limit():
    found = gadgets.find_ret_gadgets(BINARY, limit=3)
    assert len(found) <= 3


def test_gadget_str_format():
    found = gadgets.find_ret_gadgets(BINARY, limit=1)
    assert found
    text = str(found[0])
    assert text.startswith("0x")
    assert ":" in text
