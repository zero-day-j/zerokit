import os

from zerokit import elf

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")
PROTECTED = os.path.join(FIXTURES, "sample_pie_canary")
UNPROTECTED = os.path.join(FIXTURES, "sample_noprotect")


def test_checksec_hardened_binary():
    report = elf.checksec(PROTECTED)
    assert report.arch == "x86_64"
    assert report.bits == 64
    assert report.pie is True
    assert report.nx is True
    assert report.canary is True
    assert report.relro == "full"
    assert report.stripped is False


def test_checksec_unprotected_binary():
    report = elf.checksec(UNPROTECTED)
    assert report.pie is False
    assert report.nx is False
    assert report.canary is False
    assert report.relro == "none"


def test_checksec_str_and_dict():
    report = elf.checksec(PROTECTED)
    text = str(report)
    assert "PIE:" in text and "yes" in text
    d = report.as_dict()
    assert d["arch"] == "x86_64"
