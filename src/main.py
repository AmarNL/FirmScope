"""FirmScope — Pure-Python firmware triage and static analysis CLI."""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import asdict, dataclass, field
import hashlib
import json
import math
from pathlib import Path
import re
import struct
import sys
from typing import Iterable

VERSION = "0.1.0"

MAGIC_SIGNATURES: list[tuple[str, bytes]] = [
    ("SquashFS (LE)", b"hsqs"),
    ("SquashFS (BE)", b"sqsh"),
    ("ELF", b"\x7fELF"),
    ("ZIP", b"PK\x03\x04"),
    ("gzip", b"\x1f\x8b\x08"),
    ("U-Boot uImage", b"\x27\x05\x19\x56"),
    ("XZ", b"\xfd7zXZ\x00"),
    ("bzip2", b"BZh"),
]

SECRET_PATTERNS: list[tuple[str, re.Pattern[bytes]]] = [
    (
        "Private Key PEM",
        re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    ),
    (
        "AWS Access Key",
        re.compile(rb"\bAKIA[0-9A-Z]{16}\b"),
    ),
    (
        "Credential Assignment",
        re.compile(
            rb"(?i)\b(?:password|passwd|pwd|secret|api_key|apikey|token|auth_token)\s*[:=]\s*['\"]?([A-Za-z0-9_./+=-]{4,64})['\"]?"
        ),
    ),
    (
        "URL",
        re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,160}"),
    ),
]

PT_GNU_STACK = 0x6474E551
PF_X = 0x1
SHT_SYMTAB = 2
ET_EXEC = 2
ET_DYN = 3


@dataclass
class MagicHit:
    kind: str
    offset: int


@dataclass
class SecretHit:
    kind: str
    offset: int
    match: str


@dataclass
class ElfInfo:
    arch_bits: int
    endian: str
    e_type: str
    pie: bool
    nx: bool | None
    stripped: bool | None


@dataclass
class FileReport:
    path: str
    size: int
    sha256: str
    entropy: float
    high_entropy_chunks: int
    total_chunks: int
    signatures: list[MagicHit] = field(default_factory=list)
    elf: ElfInfo | None = None
    secrets: list[SecretHit] = field(default_factory=list)


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy (0.0 - 8.0 bits/byte) for a byte sequence."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def detect_pe_signature(data: bytes) -> bool:
    """Return True if data starts with a valid MZ/PE header."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 4 <= len(data) and data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
        return True
    return False


def scan_magic_signatures(data: bytes, max_hits: int = 100) -> list[MagicHit]:
    """Scan bytes for known firmware, archive, and executable magic signatures."""
    hits: list[MagicHit] = []
    if detect_pe_signature(data):
        hits.append(MagicHit(kind="PE", offset=0))

    for kind, magic in MAGIC_SIGNATURES:
        start = 0
        while len(hits) < max_hits:
            idx = data.find(magic, start)
            if idx == -1:
                break
            hits.append(MagicHit(kind=kind, offset=idx))
            start = idx + len(magic)

    hits.sort(key=lambda h: h.offset)
    return hits[:max_hits]


def parse_elf_flags(data: bytes) -> ElfInfo | None:
    """Parse ELF32/ELF64 header for PIE, NX (PT_GNU_STACK), and stripped status."""
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return None
    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return None

    endian_char = "<" if ei_data == 1 else ">"
    endian_name = "little" if ei_data == 1 else "big"
    arch_bits = 32 if ei_class == 1 else 64

    if arch_bits == 32:
        if len(data) < 52:
            return None
        e_type, _e_machine, _e_version, _e_entry, e_phoff, e_shoff, _e_flags, _e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from(
            f"{endian_char}HHIIIIIHHHHH", data, 16
        )
    else:
        if len(data) < 64:
            return None
        e_type, _e_machine, _e_version, _e_entry, e_phoff, e_shoff, _e_flags, _e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from(
            f"{endian_char}HHIQQQIHHHHH", data, 16
        )

    type_map = {1: "ET_REL", ET_EXEC: "ET_EXEC", ET_DYN: "ET_DYN", 4: "ET_CORE"}
    e_type_str = type_map.get(e_type, f"0x{e_type:x}")
    pie = e_type == ET_DYN

    nx: bool | None = None
    if e_phoff and e_phentsize and e_phnum:
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if off + e_phentsize > len(data):
                break
            if arch_bits == 32:
                p_type, _p_offset, _p_vaddr, _p_paddr, _p_filesz, _p_memsz, p_flags = struct.unpack_from(
                    f"{endian_char}IIIIIII", data, off
                )
            else:
                p_type, p_flags = struct.unpack_from(f"{endian_char}II", data, off)
            if p_type == PT_GNU_STACK:
                nx = (p_flags & PF_X) == 0
                break

    stripped: bool | None = None
    if e_shoff and e_shentsize and e_shnum:
        has_symtab = False
        parsed_any = False
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            if off + 8 > len(data):
                break
            parsed_any = True
            _sh_name, sh_type = struct.unpack_from(f"{endian_char}II", data, off)
            if sh_type == SHT_SYMTAB:
                has_symtab = True
                break
        if parsed_any:
            stripped = not has_symtab

    return ElfInfo(
        arch_bits=arch_bits,
        endian=endian_name,
        e_type=e_type_str,
        pie=pie,
        nx=nx,
        stripped=stripped,
    )


def scan_secrets(data: bytes, max_secrets: int = 50) -> list[SecretHit]:
    """Scan binary/text bytes for embedded URLs, PEM keys, and credential patterns."""
    hits: list[SecretHit] = []
    seen: set[tuple[str, str]] = set()
    for kind, pattern in SECRET_PATTERNS:
        for m in pattern.finditer(data):
            snippet = m.group(0).decode("utf-8", errors="replace").strip()
            if len(snippet) > 120:
                snippet = snippet[:117] + "..."
            key = (kind, snippet)
            if key in seen:
                continue
            seen.add(key)
            hits.append(SecretHit(kind=kind, offset=m.start(), match=snippet))
            if len(hits) >= max_secrets:
                return hits
    hits.sort(key=lambda h: h.offset)
    return hits


def analyze_file(
    path: Path,
    chunk_size: int = 4096,
    entropy_threshold: float = 7.2,
    max_secrets: int = 50,
) -> FileReport:
    """Analyze a single firmware or binary file."""
    data = path.read_bytes()
    sha256 = hashlib.sha256(data).hexdigest()
    overall_entropy = shannon_entropy(data)

    total_chunks = 0
    high_entropy_chunks = 0
    if data:
        for offset in range(0, len(data), chunk_size):
            chunk = data[offset : offset + chunk_size]
            total_chunks += 1
            if shannon_entropy(chunk) >= entropy_threshold:
                high_entropy_chunks += 1

    signatures = scan_magic_signatures(data)
    elf = parse_elf_flags(data)
    secrets = scan_secrets(data, max_secrets=max_secrets)

    return FileReport(
        path=str(path),
        size=len(data),
        sha256=sha256,
        entropy=overall_entropy,
        high_entropy_chunks=high_entropy_chunks,
        total_chunks=total_chunks,
        signatures=signatures,
        elf=elf,
        secrets=secrets,
    )


def iter_target_files(target: Path) -> Iterable[Path]:
    """Yield target file or all regular files recursively under a directory."""
    if target.is_file():
        yield target
    elif target.is_dir():
        for item in sorted(target.rglob("*")):
            if item.is_file():
                yield item


def format_text_report(reports: list[FileReport]) -> str:
    """Render file reports as human-readable text."""
    lines: list[str] = [f"FirmScope v{VERSION} — Scanned {len(reports)} file(s)", "=" * 60]
    for rep in reports:
        lines.append(f"\nFile: {rep.path}")
        lines.append(f"  Size: {rep.size} bytes | SHA-256: {rep.sha256}")
        lines.append(
            f"  Entropy: {rep.entropy:.4f} bits/byte "
            f"(high-entropy chunks: {rep.high_entropy_chunks}/{rep.total_chunks})"
        )
        if rep.signatures:
            sig_summary = ", ".join(f"{s.kind}@0x{s.offset:x}" for s in rep.signatures[:15])
            lines.append(f"  Signatures: {sig_summary}")
        else:
            lines.append("  Signatures: none")
        if rep.elf:
            lines.append(
                f"  ELF: {rep.elf.arch_bits}-bit {rep.elf.endian}-endian {rep.elf.e_type} | "
                f"PIE={rep.elf.pie} NX={rep.elf.nx} stripped={rep.elf.stripped}"
            )
        if rep.secrets:
            lines.append(f"  Secrets/URLs ({len(rep.secrets)}):")
            for sec in rep.secrets[:20]:
                lines.append(f"    - [{sec.kind}] @0x{sec.offset:x}: {sec.match}")
        else:
            lines.append("  Secrets/URLs: none")
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="firmscope",
        description="FirmScope — Pure-Python firmware triage, entropy, magic, ELF, and secret scanner.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_p = subparsers.add_parser("scan", help="Scan a firmware file or directory.")
    scan_p.add_argument("target", help="Path to firmware file or extracted directory.")
    scan_p.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )
    scan_p.add_argument("--output", "-o", help="Optional output file path.")
    scan_p.add_argument(
        "--chunk-size",
        type=int,
        default=4096,
        help="Chunk size in bytes for high-entropy region detection (default: 4096).",
    )
    scan_p.add_argument(
        "--entropy-threshold",
        type=float,
        default=7.2,
        help="Shannon entropy threshold for high-entropy chunks (default: 7.2).",
    )
    scan_p.add_argument(
        "--max-secrets",
        type=int,
        default=50,
        help="Maximum secret/URL findings per file (default: 50).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        target = Path(args.target)
        if not target.exists():
            print(f"Error: target not found: {target}", file=sys.stderr)
            return 2

        reports = [
            analyze_file(
                p,
                chunk_size=args.chunk_size,
                entropy_threshold=args.entropy_threshold,
                max_secrets=args.max_secrets,
            )
            for p in iter_target_files(target)
        ]

        if args.format == "json":
            rendered = json.dumps(
                {"version": VERSION, "files": [asdict(r) for r in reports]},
                indent=2,
            ) + "\n"
        else:
            rendered = format_text_report(reports)

        if args.output:
            Path(args.output).write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
