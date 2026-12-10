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


def test_diff_cli(tmp_path):
    a = tmp_path / "a.bin"
    b = tmp_path / "b.bin"
    a.write_bytes(b"\x00\x00\x00\x00")
    b.write_bytes(b"\x00\xff\x00\x00")
    result = run("diff", str(a), str(b))
    assert b"0x1" in result.stdout


def test_scaffold_cli(tmp_path):
    out = tmp_path / "solve.py"
    run("scaffold", str(out), "--binary", "./chall")
    assert out.exists()
    assert "pwn import" in out.read_text()


def test_shellcode_cli():
    result = run("shellcode", "execve-x86_64")
    assert result.stdout.endswith(b"\x0f\x05")


def test_shellcode_cli_revshell_requires_ip_port():
    result = subprocess.run(
        [sys.executable, "-m", "zerokit.cli", "shellcode", "revshell-x86_64"],
        capture_output=True,
    )
    assert result.returncode == 1
