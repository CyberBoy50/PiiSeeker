# PiiSeeker

**Pakistan-aware PII scanner and redactor — find CNICs, mobile numbers, IBANs, cards and secrets hiding in your files before someone else does.**

PiiSeeker is a Python command-line tool that scans text, CSV and JSON files for personally identifiable information (PII), reports every finding with a confidence score and evidence, and can write redacted copies with the sensitive values masked or removed. It was built for Pakistani data first: CNIC numbers, Pakistani mobile numbers, PK IBANs with real checksum validation, NTNs and passport numbers get dedicated recognizers, alongside the standard international patterns (email, credit cards, IBANs, IP addresses, API keys and other secrets).

Reports are bilingual — every summary and finding is shown in Urdu and English — because the people who most need to act on a PII leak in Pakistan should be able to read the report comfortably.

- **22 numbered rules (PI-001 … PI-022)**, each with its own validation logic, severity and evidence text
- **Real checksum validation**: IBAN mod-97, credit-card Luhn, CNIC plausibility heuristics, mobile operator prefixes
- **Confidence scoring**: context keywords (in English *and* Urdu) raise or lower each score, and every finding explains *why* it fired
- **Urdu-digit aware**: numbers written with Urdu digits (۰۱۲۳۴۵۶۷۸۹) are recognised too
- **Safe redaction**: writes `<name>.redacted<ext>` copies; originals are never touched unless you explicitly pass `--in-place`
- **Zero dependencies**: Python 3.10+ standard library only — nothing to `pip install`

## Upstream

PiiSeeker is an independent upgrade inspired by the public concept of **[microsoft/presidio](https://github.com/microsoft/presidio)** (MIT License) — Microsoft's PII detection and anonymization framework. Presidio is a powerful general-purpose library, but it has no Pakistani recognizers (no CNIC, no PK mobile, no PK IBAN bank codes), needs NLP models and dependencies, and reports in English only. PiiSeeker keeps the detect → score → anonymize idea, rewrites it from scratch in dependency-free Python, and adds the Pakistan-specific layer. **No upstream code is copied** — every recognizer, validator and report line here is original.

## Quick start (step by step)

You need: Python 3.10 or newer. Nothing else — no `pip install`, no API key, fully offline.

**Step 1 — Download the tool**

```bash
git clone https://github.com/CyberBoy50/PiiSeeker.git
cd PiiSeeker
```

**Step 2 — Check it runs**

```bash
python3 -m piiseeker --version
```

You should see:

```
PiiSeeker 1.0.0
```

**Step 3 — Run the included example**

```bash
python3 -m piiseeker scan examples/sample.txt
```

You should see (first lines):

```
PiiSeeker v1.0.0 — حساس معلومات کی رپورٹ / Sensitive Information Report

خلاصہ / Summary
جانچی گئی فائلیں / Files scanned:        1
کل نتائج / Total findings:              9
سب سے زیادہ شدت / Highest severity:    high (زیادہ)
```

**Step 4 — Scan your own file**

```bash
python3 -m piiseeker scan my-file.txt
```

**Step 5 — Hide the sensitive values (redaction)**

```bash
python3 -m piiseeker scan my-file.txt --redact-mode mask
cat my-file.redacted.txt
```

A mobile number like `0345-4210441` comes out as `0345-***0441` in the redacted copy.

Full command list: see [Usage](#usage) below. All rules: `python3 -m piiseeker rules`.

## Install

PiiSeeker needs only Python 3.10 or newer:

```bash
git clone https://github.com/CyberBoy50/PiiSeeker.git
cd PiiSeeker
python3 -m piiseeker --version
```

Optionally install the `piiseeker` command:

```bash
pip install .
piiseeker --version
```

## Usage

### Scan files

```bash
# Scan one file (bilingual Urdu/English report)
python3 -m piiseeker scan customers.txt

# Scan a whole folder
python3 -m piiseeker scan ./exports --recursive

# Machine-readable JSON report (values masked by default)
python3 -m piiseeker scan data.csv data.json --format json --output report.json

# Only high-confidence findings
python3 -m piiseeker scan customers.txt --min-confidence 0.8

# Run only specific rules, or exclude noisy ones
python3 -m piiseeker scan customers.txt --rules PI-001,PI-002,PI-006
python3 -m piiseeker scan server.log --exclude-rules PI-012,PI-013

# List all 22 rules
python3 -m piiseeker rules
```

Exit codes make PiiSeeker CI-friendly: `0` = clean (or below your `--fail-on` severity), `1` = findings at/above the threshold (default `--fail-on high`), `2` = usage or file error.

### Redact

Redaction always writes a **new copy** — your original file is left exactly as it was:

```bash
# Masked copy: 35202-*******-1, 0300-***4567, t***@example.com
python3 -m piiseeker scan customers.txt --redact-mode mask
# -> creates customers.redacted.txt

# Full token redaction: [REDACTED:CNIC], [REDACTED:EMAIL], ...
python3 -m piiseeker scan data.json --redact-mode token --redact-dir ./clean

# Overwrite the original (explicit opt-in, use on copies you own)
python3 -m piiseeker scan copy-of-data.csv --redact-mode mask --in-place
```

CSV redaction masks only the offending cells and keeps the table structure. JSON redaction walks every string value (and numeric values such as a CNIC stored as a number), redacts in place in the data tree, and writes valid JSON back out.

### Example

Given a file containing synthetic test data:

```text
CNIC: 35202-1234567-1
Mobile: 0300-1234567
IBAN: PK93MEZN0000001234567890
```

PiiSeeker reports (excerpt):

```text
خلاصہ / Summary
------------------------------------------------------------------------
کل نتائج / Total findings:              3
سب سے زیادہ شدت / Highest severity:    high (زیادہ)

  [PI-001] CNIC (قومی شناختی کارڈ) — شدت/severity: high (زیادہ), اعتماد/confidence: 0.98
    مقام / Location: sample.txt:1:7
    چھپائی ہوئی قدر / Masked value: 35202-*******-1
    ثبوت / Evidence: CNIC #####-#######-# format; province digit 3 plausible; ...
```

Raw values are **masked in every report** by default. `--include-raw` exists for JSON reports when you truly need the raw match in your own pipeline — handle that output as sensitive data.

Ready-made synthetic examples live in [`examples/`](examples/):

```bash
python3 -m piiseeker scan examples/sample.txt examples/customers.csv examples/profile.json
```

## Rules

| Rule | Detects | Validation |
|------|---------|------------|
| PI-001 | CNIC, hyphenated `#####-#######-#` (spaces allowed) | Province-digit & serial plausibility heuristics |
| PI-002 | CNIC, 13 digits without hyphens | Heuristics + CNIC/NADRA context boost; timestamps penalised |
| PI-003 | Pakistani mobile, national `03XX-XXXXXXX` | Operator-prefix list (0300–0349, 0355) |
| PI-004 | Pakistani mobile, `+92` / `0092` international | Converted to national form, then prefix check |
| PI-005 | PTCL landline | Recognised area-code list |
| PI-006 | PK IBAN `PK##` + bank code + 16 digits | **mod-97 checksum must pass**; bank-code list |
| PI-007 | PK IBAN shape, checksum fails | Flagged as possible typo / fake account |
| PI-008 | Generic (non-PK) IBAN | **mod-97 checksum must pass** |
| PI-009 | Email address | Domain structure |
| PI-010 | Credit/debit card | **Luhn checksum must pass**; brand detection |
| PI-011 | Card-like number failing Luhn | Only with card keywords nearby |
| PI-012 | IPv4 address | Octet range; version strings penalised |
| PI-013 | IPv6 address | `ipaddress` module validation |
| PI-014 | URL with embedded `user:password@` | — |
| PI-015 | AWS access key ID | `AKIA/ASIA/ABIA/ACCA` prefix |
| PI-016 | JWT | Header base64-decodes to JSON with `alg`/`typ` |
| PI-017 | PEM private-key header | — |
| PI-018 | `password=` / `api_key=` / `secret=` assignments | Placeholder values ignored; only the value is redacted |
| PI-019 | Pakistani passport (2 letters + 7 digits) | Requires passport context nearby |
| PI-020 | NTN tax number `XXXXXXX-X` | Requires NTN/tax/FBR context nearby |
| PI-021 | Date of birth | Requires birth/DOB context nearby |
| PI-022 | Prefixed API tokens (`sk-`, `ghp_`, `github_pat_`, `xox-`, `glpat-`, `AIza`) | Known prefixes |

When several rules match the same span (for example a JWT assigned to `token=`), the highest-priority rule wins so each secret is reported once, under its most specific rule.

## How confidence works

Every rule starts from a base score. Checksums move it decisively — a PK IBAN that passes mod-97 scores 0.97, one that fails scores 0.55 under PI-007. Context keywords within ~60 characters (English or Urdu: `CNIC`, `NADRA`, `شناخت`, `موبائل`, `پاسپورٹ`…) raise the score; implausible details (a CNIC province digit of 9, a 13-digit number next to the word "timestamp") lower it. Use `--min-confidence` to tune the noise/precision trade-off, and read the per-finding **evidence** line to see exactly which signals fired.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

**132 tests, all passing.** The suite covers every rule (positive and negative cases), the checksum validators, CSV/JSON scanning with field names and JSON paths, redaction in all three formats, exit codes, and the bilingual report. All PII values in the tests and examples are synthetic (e.g. CNIC `35202-1234567-1`, card `4242 4242 4242 4242`, a PK IBAN whose check digits were computed for testing).

## AUTHORISED USE ONLY

PiiSeeker is a defensive tool for finding sensitive data **in data you own or have written permission to process** — your own exports, your organisation's logs and databases, or a client's data under an agreed security review. Only scan files you are authorised to inspect. Do not use it to harvest other people's personal information from data you have no right to access. Reports and redacted files can still contain partial identifiers (masked values, file locations) — store and share them as carefully as the originals. If a scan finds real secrets (private keys, passwords, tokens), treat them as compromised: rotate them, don't just redact the file.

## Known limits (honest list)

- **Pattern-based, no NLP/ML.** Unlike Presidio's NLP recognizers, PiiSeeker does not detect person names, street addresses or free-text locations. It finds structured identifiers and secrets, which are the highest-risk leaks in exports and logs.
- **CNIC has no public checksum**, so CNIC detection is structural + heuristic. A bare 13-digit number with no context scores low (~0.55) by design; hyphenated CNICs score high. A random 13-digit number can still false-positive at low confidence — the evidence line tells you why.
- **Context-gated rules can miss.** Passport, NTN and date-of-birth only fire with a nearby keyword (English or Urdu), to keep false positives near zero. A passport number alone in a bare list will be missed.
- **Text, CSV and JSON only.** No PDF, DOCX, XLSX, images/OCR or database connections. Binary files are skipped, files over 10 MB are skipped, and stdin is not supported.
- **One unit at a time.** Text is scanned line by line, so a secret split across two lines is missed. JSON locations (line/column) are best-effort — the JSON path (e.g. `$.user.cnic`) is the reliable locator.
- **JSON redaction re-formats** the document (2-space indent) and a redacted numeric value becomes a string. CSV redaction normalises quoting via Python's `csv` module.
- **Bank-code list is partial.** A checksum-valid PK IBAN from a bank missing from the list still scores 0.90 and is reported; only the "known bank" note is absent.
- **Secret coverage is prefix/assignment based.** High-entropy strings with no known prefix and no `key=` label are not flagged, to avoid drowning reports in hashes and IDs.

## Project layout

```text
piiseeker/
├── piiseeker/
│   ├── __main__.py      # python -m piiseeker
│   ├── cli.py           # argument parsing, exit codes
│   ├── recognizers.py   # the 22 numbered rules (PI-001 … PI-022)
│   ├── validators.py    # Luhn, IBAN mod-97, CNIC/mobile heuristics
│   ├── scanner.py       # text / CSV / JSON scanning + redaction output
│   ├── report.py        # bilingual Urdu/English + JSON reports
│   ├── masking.py       # per-type masking (35202-*******-1, …)
│   └── models.py        # Finding dataclass, severities
├── tests/               # 132 unittest tests
└── examples/            # synthetic sample files
```

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 CyberBoy50.

Upstream concept: [microsoft/presidio](https://github.com/microsoft/presidio) (MIT). PiiSeeker is an original reimplementation with Pakistan-specific recognizers; it is not affiliated with Microsoft.
