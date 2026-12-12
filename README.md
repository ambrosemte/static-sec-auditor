# Static Security Auditor (SAST, Entropy Secret Scanner & Binary Triage CLI)

*Personal cybersecurity portfolio project by Ambrose Yohanna Maikai. Zero external dependencies — runs on Python 3.9+ across macOS and Linux, exporting GitHub Code Scanning-compatible SARIF 2.1.0 reports.*

## Overview
Security engineers auditing brownfield repositories and compiled binaries need fast, scriptable triage before diving into manual review or Ghidra disassembly. This CLI provides three integrated analysis engines:

1. **Multi-Language SAST (`SAST-*`)**: Detects SQL Injection (`CWE-89`), OS Command Injection (`CWE-78`), Unsafe Deserialization (`CWE-502`), Disabled TLS Verification (`CWE-295`), Weak Cryptography (`CWE-327`), and DOM XSS/Eval sinks (`CWE-79`) across Python, PHP/Laravel, JavaScript/TypeScript, Dart/Flutter, and Java.
2. **Signature + Shannon-Entropy Secret Scanner (`SEC-*`)**: Detects hardcoded AWS keys, Paystack live keys, PEM private keys, JWTs, and high-entropy credential assignments (`CWE-798`).
3. **Binary Artifact Triage (`inspect_binary_file`)**: Identifies ELF, Mach-O 64-bit (macOS), Universal Mach-O, and PE headers, extracts printable strings and embedded URLs/secrets, and flags risky native APIs (`ptrace`, `system`, `strcpy`, `dlopen`, `VirtualAlloc`) for follow-up reverse engineering in **Ghidra** / `otool`.
4. **CI/CD Security Gate & SARIF 2.1.0 Export**: Generates standard SARIF JSON for GitHub Security tab integration and supports `--fail-on high|critical` pipeline enforcement.

## Quick Start (macOS / Linux)

```bash
# Run automated verification tests (SAST, secret detection, SARIF export, Mach-O binary triage)
python3 -m unittest discover -s tests -v

# Scan the included vulnerable fixture and emit SARIF + Markdown reports
python3 sec_auditor.py fixtures --sarif-out audit.sarif --md-out audit_report.md
```

## Project Structure
```text
static-sec-auditor/
├── sec_auditor.py                  # SAST, entropy secret scanner, binary triage & SARIF CLI
├── fixtures/
│   └── vulnerable_sample.py        # Synthetic vulnerable backend target for verification
└── tests/
    └── test_sec_auditor.py         # Automated test suite
```
