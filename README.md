# FirmScope

> **Guide & Preview:** [amarnl.github.io/guides/firmscope.html](https://amarnl.github.io/guides/firmscope.html) · **Hub:** [amarnl.github.io](https://amarnl.github.io/)

> **Status:** v0.1.0 Working CLI (Pure Python 3.12 stdlib, zero external dependencies)

Cross-platform firmware triage CLI for analyzing firmware images and extracted filesystems for entropy, magic signatures, embedded secrets/URLs/keys, and ELF hardening flags.

## Features (v0.1.0)

- **Entropy analysis:** Overall Shannon entropy and per-chunk high-entropy detection (4 KB default)
- **Magic signature detection:** SquashFS (LE/BE), ELF, PE, ZIP, gzip, U-Boot uImage, XZ, bzip2
- **Secret & URL triage:** PEM private keys, AWS access keys, hardcoded credential assignments, and HTTP/HTTPS URLs
- **ELF hardening parser:** Pure-Python ELF32/ELF64 inspection for `PIE`, `NX` (`PT_GNU_STACK`), and `stripped` (`.symtab`)
- **Output formats:** Human-readable text or structured JSON (`--format json`)

## Usage

```bash
# Scan a firmware image (text output)
python -m src.main scan firmware.bin

# Scan an extracted directory and save JSON report
python -m src.main scan ./extracted_fs --format json -o report.json

# Customize chunk size and entropy threshold
python -m src.main scan firmware.bin --chunk-size 4096 --entropy-threshold 7.2
```

## Tests

```bash
python -m unittest discover -s tests
```

> **Authorized Use Only:** Intended for analyzing firmware images of devices you own or are explicitly authorized to audit.

## Structure

```text
FirmScope/
├── README.md
├── ROADMAP.md
├── src/
│   └── main.py
└── tests/
    └── test_main.py
```
