# Static Security & Binary Triage Audit Report

- **Source / Secret Findings:** 7
- **Binary Artifacts Triaged:** 0

## Code & Secret Findings
| Rule | Severity | CWE | File:Line | Description |
|---|---|---|---|---|
| SEC-JWT-04 | High | CWE-798 | `fixtures/vulnerable_sample.py:8` | Hardcoded secret signature matched (SEC-JWT-04) |
| SEC-ENTROPY-05 | High | CWE-798 | `fixtures/vulnerable_sample.py:9` | High-entropy hardcoded credential in `SECRET_KEY` (H=4.95) |
| SAST-SQLI-01 | Critical | CWE-89 | `fixtures/vulnerable_sample.py:13` | Potential SQL Injection via dynamic string interpolation/concatenation |
| SAST-CMDI-02 | Critical | CWE-78 | `fixtures/vulnerable_sample.py:18` | OS Command Injection sink (shell=True / os.system / PHP exec) |
| SAST-DESER-03 | High | CWE-502 | `fixtures/vulnerable_sample.py:22` | Unsafe Deserialization (pickle.loads / yaml.load / PHP unserialize) |
| SAST-CRYPTO-05 | Medium | CWE-327 | `fixtures/vulnerable_sample.py:26` | Weak Cryptographic Hash (MD5 / SHA1) used in application logic |
| SAST-TLS-04 | High | CWE-295 | `fixtures/vulnerable_sample.py:30` | Disabled TLS Certificate Verification (verify=False / CURLOPT_SSL_VERIFYPEER=false) |
