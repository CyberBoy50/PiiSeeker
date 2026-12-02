"""PiiSeeker — Pakistan-aware PII scanner.

An original, standard-library-only Python CLI that detects and redacts
personally identifiable information (PII) in text, CSV and JSON files,
with dedicated recognizers for Pakistani identifiers (CNIC, mobile
numbers, PK IBANs, NTN, passport) alongside common international
patterns (email, credit cards, IBANs, IP addresses, secrets).

PiiSeeker is an independent upgrade inspired by the public concept of
microsoft/presidio (MIT). It shares no code with the upstream project.
"""

__version__ = "1.0.0"
__all__ = ["__version__"]
