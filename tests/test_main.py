"""Unit tests for FirmScope."""

import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from src.main import (
    analyze_file,
    parse_elf_flags,
    scan_magic_signatures,
    scan_secrets,
    shannon_entropy,
)


def make_minimal_elf64(e_type: int = 3, nx: bool = True, stripped: bool = True) -> bytes:
    """Construct a minimal valid 64-bit little-endian ELF binary for testing."""
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    phoff = 64
    phentsize = 56
    phnum = 1
    shoff = phoff + phentsize
    shentsize = 64
    shnum = 1
    ehdr_rest = struct.unpack("<H", struct.pack("<H", e_type))[0]
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        ehdr_rest,
        0x3E,  # x86_64
        1,
        0,
        phoff,
        shoff,
        0,
        64,
        phentsize,
        phnum,
        shentsize,
        shnum,
        0,
    )
    p_flags = 6 if nx else 7  # PF_R|PF_W vs PF_R|PF_W|PF_X
    phdr = struct.pack("<IIQQQQQQ", 0x6474E551, p_flags, 0, 0, 0, 0, 0, 0)
    sh_type = 1 if stripped else 2  # SHT_PROGBITS vs SHT_SYMTAB
    shdr = struct.pack("<IIQQQQIIQQ", 0, sh_type, 0, 0, 0, 0, 0, 0, 0, 0)
    return ehdr + phdr + shdr


class FirmScopeTests(unittest.TestCase):
    def test_shannon_entropy(self) -> None:
        self.assertEqual(shannon_entropy(b""), 0.0)
        self.assertEqual(shannon_entropy(b"\x00" * 128), 0.0)
        high = bytes(range(256))
        self.assertGreater(shannon_entropy(high), 7.9)

    def test_magic_signatures_and_secrets(self) -> None:
        blob = (
            b"\x00" * 16
            + b"hsqs"
            + b"....\x27\x05\x19\x56"
            + b"https://firmware.example.local/api?v=1 "
            + b"password='SuperSecretValue123' "
            + b"-----BEGIN RSA PRIVATE KEY-----"
        )
        sigs = scan_magic_signatures(blob)
        kinds = [s.kind for s in sigs]
        self.assertIn("SquashFS (LE)", kinds)
        self.assertIn("U-Boot uImage", kinds)

        secrets = scan_secrets(blob)
        sec_kinds = {s.kind for s in secrets}
        self.assertIn("URL", sec_kinds)
        self.assertIn("Credential Assignment", sec_kinds)
        self.assertIn("Private Key PEM", sec_kinds)

    def test_elf_flags(self) -> None:
        elf_hardened = make_minimal_elf64(e_type=3, nx=True, stripped=True)
        info = parse_elf_flags(elf_hardened)
        self.assertIsNotNone(info)
        assert info is not None
        self.assertTrue(info.pie)
        self.assertTrue(info.nx)
        self.assertTrue(info.stripped)

        elf_unhardened = make_minimal_elf64(e_type=2, nx=False, stripped=False)
        info2 = parse_elf_flags(elf_unhardened)
        self.assertIsNotNone(info2)
        assert info2 is not None
        self.assertFalse(info2.pie)
        self.assertFalse(info2.nx)
        self.assertFalse(info2.stripped)

    def test_analyze_file_and_cli_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "fw.bin"
            sample.write_bytes(make_minimal_elf64() + b"PK\x03\x04http://192.168.1.1/update")
            rep = analyze_file(sample)
            self.assertEqual(rep.size, sample.stat().st_size)
            self.assertIsNotNone(rep.elf)

            proc = subprocess.run(
                [sys.executable, "-m", "src.main", "scan", str(sample), "--format", "json"],
                capture_output=True,
                text=True,
                check=True,
            )
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["version"], "0.1.0")
            self.assertEqual(len(payload["files"]), 1)

    def test_cli_help(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "src.main", "--help"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("FirmScope", proc.stdout)


if __name__ == "__main__":
    unittest.main()
