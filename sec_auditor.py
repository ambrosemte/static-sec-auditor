"""Multi-language SAST, Entropy Secret Scanner, Binary Triage & SARIF Exporter.

Designed for AppSec code audits, CI/CD security gates, and initial reverse-engineering
triage of compiled ELF/Mach-O/PE artifacts on macOS and Linux.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
from collections import Counter
from dataclasses import asdict, dataclass
from typing import Any

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

SAST_RULES: list[tuple[str, str, str, str, re.Pattern[str]]] = [
    (
        "SAST-SQLI-01",
        "Critical",
        "CWE-89",
        "Potential SQL Injection via dynamic string interpolation/concatenation",
        re.compile(
            r"(f[\"'][^\"']*\b(SELECT|INSERT|UPDATE|DELETE)\b[^\n]*\{|\b(SELECT|INSERT|UPDATE|DELETE)\b[^\n]*([\"']\s*\+|\.\s*\$|%\s*\())",
            re.IGNORECASE,
        ),
    ),
    (
        "SAST-CMDI-02",
        "Critical",
        "CWE-78",
        "OS Command Injection sink (shell=True / os.system / PHP exec)",
        re.compile(r"(os\.system\(|subprocess\.(Popen|run|call)\([^\n]*shell\s*=\s*True|\b(shell_exec|passthru|system)\s*\()"),
    ),
    (
        "SAST-DESER-03",
        "High",
        "CWE-502",
        "Unsafe Deserialization (pickle.loads / yaml.load / PHP unserialize)",
        re.compile(r"(pickle\.loads\(|yaml\.load\((?![^\n]*SafeLoader)|\bunserialize\s*\()"),
    ),
    (
        "SAST-TLS-04",
        "High",
        "CWE-295",
        "Disabled TLS Certificate Verification (verify=False / CURLOPT_SSL_VERIFYPEER=false)",
        re.compile(r"(verify\s*=\s*False|CURLOPT_SSL_VERIFYPEER\s*,\s*(false|0)|badCertificateCallback\s*=\s*\([^\)]*\)\s*=>\s*true)", re.IGNORECASE),
    ),
    (
        "SAST-CRYPTO-05",
        "Medium",
        "CWE-327",
        "Weak Cryptographic Hash (MD5 / SHA1) used in application logic",
        re.compile(r"(hashlib\.(md5|sha1)\(|\b(md5|sha1)\s*\(\$)"),
    ),
    (
        "SAST-XSS-06",
        "High",
        "CWE-79",
        "DOM XSS / Unsafe Code Execution sink (eval / innerHTML / dangerouslySetInnerHTML)",
        re.compile(r"(\beval\s*\(|innerHTML\s*=|dangerouslySetInnerHTML)"),
    ),
]

SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("SEC-AWS-01", "Critical", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("SEC-PAYSTACK-02", "Critical", re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b")),
    ("SEC-PEM-03", "Critical", re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("SEC-JWT-04", "High", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
]

GENERIC_ASSIGN_RE = re.compile(
    r"(?i)(api_key|secret_key|private_key|auth_token|password)\s*[:=]\s*[\"']([^\s\"']{20,})[\"']"
)

SOURCE_EXTENSIONS = {".py", ".php", ".js", ".ts", ".tsx", ".dart", ".java", ".env", ".yml", ".yaml"}

BINARY_MAGICS: list[tuple[bytes, str]] = [
    (b"\x7fELF", "ELF (Linux/Unix executable or shared object)"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit (macOS little-endian)"),
    (b"\xfe\xed\xfa\xcf", "Mach-O 64-bit (macOS big-endian)"),
    (b"\xca\xfe\xba\xbe", "Mach-O Universal / Java Class"),
    (b"MZ", "PE / COFF (Windows executable/DLL)"),
]

SUSPICIOUS_BINARY_APIS = (
    b"system",
    b"popen",
    b"strcpy",
    b"sprintf",
    b"dlopen",
    b"ptrace",
    b"VirtualAlloc",
    b"CreateRemoteThread",
)


@dataclass
class AuditFinding:
    rule_id: str
    category: str
    severity: str
    cwe: str
    file_path: str
    line: int
    message: str
    snippet: str


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def scan_source_file(path: str) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            lines = fh.readlines()
    except OSError:
        return findings

    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//")):
            continue

        for rule_id, severity, cwe, msg, pattern in SAST_RULES:
            if pattern.search(line):
                findings.append(
                    AuditFinding(rule_id, "SAST", severity, cwe, path, lineno, msg, stripped[:120])
                )

        for rule_id, severity, pattern in SECRET_PATTERNS:
            if pattern.search(line):
                findings.append(
                    AuditFinding(
                        rule_id,
                        "Secret",
                        severity,
                        "CWE-798",
                        path,
                        lineno,
                        f"Hardcoded secret signature matched ({rule_id})",
                        stripped[:120],
                    )
                )

        for match in GENERIC_ASSIGN_RE.finditer(line):
            candidate = match.group(2)
            if shannon_entropy(candidate) >= 3.6 and "example" not in candidate.lower():
                findings.append(
                    AuditFinding(
                        "SEC-ENTROPY-05",
                        "Secret",
                        "High",
                        "CWE-798",
                        path,
                        lineno,
                        f"High-entropy hardcoded credential in `{match.group(1)}` (H={shannon_entropy(candidate):.2f})",
                        stripped[:120],
                    )
                )

    return findings


def inspect_binary_file(path: str) -> dict[str, Any]:
    """Performs static reverse-engineering triage on a compiled binary artifact."""
    with open(path, "rb") as fh:
        data = fh.read()

    fmt = "Unknown/Raw Binary"
    for magic, label in BINARY_MAGICS:
        if data.startswith(magic):
            fmt = label
            break

    printable = [m.group(0).decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{6,}", data)]
    urls = [s for s in printable if s.startswith(("http://", "https://"))]
    flagged_apis = sorted({api.decode("ascii") for api in SUSPICIOUS_BINARY_APIS if api in data})
    embedded_secrets = [
        s for s in printable if any(pat.search(s) for _, _, pat in SECRET_PATTERNS)
    ]

    return {
        "file_path": path,
        "size_bytes": len(data),
        "format": fmt,
        "printable_string_count": len(printable),
        "extracted_urls": urls,
        "flagged_apis": flagged_apis,
        "embedded_secrets": embedded_secrets,
    }


def scan_directory(target_dir: str) -> tuple[list[AuditFinding], list[dict[str, Any]]]:
    findings: list[AuditFinding] = []
    binary_reports: list[dict[str, Any]] = []

    for root, dirs, files in os.walk(target_dir):
        dirs[:] = [d for d in dirs if d not in {".git", ".venv", "node_modules", "__pycache__"}]
        for fname in sorted(files):
            fpath = os.path.join(root, fname)
            _, ext = os.path.splitext(fname)
            if ext.lower() in SOURCE_EXTENSIONS:
                findings.extend(scan_source_file(fpath))
            elif ext.lower() in {".bin", ".elf", ".macho", ".so", ".dylib", ".exe"}:
                binary_reports.append(inspect_binary_file(fpath))

    return findings, binary_reports


def export_sarif(findings: list[AuditFinding]) -> dict[str, Any]:
    level_map = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note"}
    results = [
        {
            "ruleId": f.rule_id,
            "level": level_map.get(f.severity, "warning"),
            "message": {"text": f"{f.message} ({f.cwe})"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file_path},
                        "region": {"startLine": f.line},
                    }
                }
            ],
        }
        for f in findings
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "static-sec-auditor",
                        "version": "1.0.0",
                    }
                },
                "results": results,
            }
        ],
    }


def render_markdown(findings: list[AuditFinding], binary_reports: list[dict[str, Any]]) -> str:
    lines = [
        "# Static Security & Binary Triage Audit Report",
        "",
        f"- **Source / Secret Findings:** {len(findings)}",
        f"- **Binary Artifacts Triaged:** {len(binary_reports)}",
        "",
        "## Code & Secret Findings",
        "| Rule | Severity | CWE | File:Line | Description |",
        "|---|---|---|---|---|",
    ]
    for f in findings:
        lines.append(f"| {f.rule_id} | {f.severity} | {f.cwe} | `{f.file_path}:{f.line}` | {f.message} |")

    if binary_reports:
        lines.extend(["", "## Binary Triage Results"])
        for rep in binary_reports:
            lines.append(
                f"- **`{rep['file_path']}`** ({rep['format']}, {rep['size_bytes']} bytes): "
                f"APIs={rep['flagged_apis']}, URLs={rep['extracted_urls']}, Secrets={len(rep['embedded_secrets'])}"
            )
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="SAST, Secret Scanner & Binary Triage CLI")
    parser.add_argument("target", help="Directory or file to scan")
    parser.add_argument("--sarif-out", help="Write GitHub-compatible SARIF 2.1.0 report")
    parser.add_argument("--md-out", help="Write Markdown audit report")
    parser.add_argument("--fail-on", choices=["low", "medium", "high", "critical"], help="Exit non-zero if finding >= threshold")
    args = parser.parse_args()

    if os.path.isdir(args.target):
        findings, binary_reports = scan_directory(args.target)
    else:
        findings = scan_source_file(args.target)
        binary_reports = []

    md = render_markdown(findings, binary_reports)
    print(md)

    if args.sarif_out:
        with open(args.sarif_out, "w", encoding="utf-8") as fh:
            json.dump(export_sarif(findings), fh, indent=2)
    if args.md_out:
        with open(args.md_out, "w", encoding="utf-8") as fh:
            fh.write(md)

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER.get(f.severity.lower(), 0) >= threshold for f in findings):
            sys.exit(2)


if __name__ == "__main__":
    main()
