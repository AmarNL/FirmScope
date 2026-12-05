# FirmScope

> **Status:** Early Scaffold / Planning

Cross-platform firmware triage dashboard wrapping extraction (`binwalk`, `unsquashfs`, `ubireader`, `jefferson`), secret scanning (`firmwalker`), and ELF hardening checks (`checksec`) into a single clickable HTML/Markdown audit report.

## Planned Features

- Unified extraction pipeline for SquashFS, UBI/UBIFS, and JFFS2 images
- Automated secret, key, and config-file triage
- ELF binary hardening summary (NX, PIE, Canary, RELRO)
- Exportable HTML & Markdown audit report

> **Authorized Use Only:** Intended for analyzing firmware images of devices you own or are explicitly authorized to audit.

## Structure

```text
FirmScope/
├── README.md
├── ROADMAP.md
└── src/
    └── main.py
```
