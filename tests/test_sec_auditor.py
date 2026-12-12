"""Automated test suite for SAST, Secret Scanner, Binary Triage, and SARIF export."""

from __future__ import annotations

import os
import tempfile
import unittest

from sec_auditor import export_sarif, inspect_binary_file, scan_directory


class TestStaticSecAuditor(unittest.TestCase):
    def test_scans_fixtures_and_exports_valid_sarif(self) -> None:
        fixtures_dir = os.path.join(os.path.dirname(__file__), "..", "fixtures")
        findings, _ = scan_directory(fixtures_dir)
        rule_ids = {f.rule_id for f in findings}

        self.assertIn("SAST-SQLI-01", rule_ids)
        self.assertIn("SAST-CMDI-02", rule_ids)
        self.assertIn("SAST-DESER-03", rule_ids)
        self.assertIn("SAST-TLS-04", rule_ids)
        self.assertIn("SAST-CRYPTO-05", rule_ids)
        self.assertIn("SEC-JWT-04", rule_ids)
        self.assertIn("SEC-ENTROPY-05", rule_ids)

        sarif = export_sarif(findings)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), len(findings))

    def test_binary_triage_detects_macho_header_apis_urls_and_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_path = os.path.join(tmp, "sample_agent.macho")
            payload = (
                b"\xcf\xfa\xed\xfe"
                + b"\x00\x00\x00\x00"
                + b"https://c2.synthetic-lab.test/checkin\x00"
                + b"ptrace\x00system\x00strcpy\x00"
                + b"AKIAIOSFODNN7EXAMPLE\x00"
            )
            with open(bin_path, "wb") as fh:
                fh.write(payload)

            report = inspect_binary_file(bin_path)
            self.assertIn("Mach-O 64-bit", report["format"])
            self.assertIn("https://c2.synthetic-lab.test/checkin", report["extracted_urls"])
            self.assertEqual(report["flagged_apis"], ["ptrace", "strcpy", "system"])
            self.assertEqual(report["embedded_secrets"], ["AKIAIOSFODNN7EXAMPLE"])


if __name__ == "__main__":
    unittest.main()
