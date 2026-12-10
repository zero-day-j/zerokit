import os
import subprocess
import sys

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")
BINARY = os.path.join(FIXTURES, "sample_noprotect")


def run(*args):
    return subprocess.run(
        [sys.executable, "-m", "zerokit.cli", *args],
        capture_output=True,
        check=True,
    )


def test_cyclic_cli():
    result = run("cyclic", "20")
    assert len(result.stdout.rstrip(b"\n")) in (20, 21)  # tty adds newline


def test_cyclic_find_cli():
    result = run("cyclic-find", "0x61616161")
    assert result.stdout.strip() == b"0"


def test_checksec_cli():
    result = run("checksec", BINARY)
    assert b"PIE:" in result.stdout
    assert b"NX:" in result.stdout


def test_fmtprobe_cli():
    result = run("fmtprobe", "--max-args", "3")
    assert b"%1$p" in result.stdout


def test_xor_cli():
    result = run("xor", "AB", "01")
    assert result.stdout == bytes([ord("A") ^ 1, ord("B") ^ 1])
