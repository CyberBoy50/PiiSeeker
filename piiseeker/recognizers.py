"""Numbered PII recognizers (PI-001 .. PI-022).

Every recognizer is a numbered rule with its own pattern, validation
logic, confidence scoring and evidence text. The code is original,
written from the public concept of PII detection; no upstream code
is copied.
"""

from __future__ import annotations

import base64
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Callable, Optional

from .masking import mask_value
from .models import Finding
from .validators import (
    PK_BANK_CODES,
    PK_LANDLINE_AREAS,
    card_brand,
    cnic_plausibility,
    iban_mod97_valid,
    luhn_valid,
    mobile_plausible,
)

HandlerResult = tuple[float, str, Optional[tuple[int, int]], Optional[str]]
Handler = Callable[[re.Match, str, str], Optional[HandlerResult]]


@dataclass
class Rule:
    rule_id: str
    name: str
    entity_type: str
    severity: str
    urdu_name: str
    description: str
    pattern: re.Pattern
    handler: Handler
    priority: int = 50  # higher wins overlap resolution
    context_keywords: tuple[str, ...] = field(default_factory=tuple)


# Urdu / Arabic-Indic digits map 1:1 onto ASCII digits, so spans stay aligned.
_DIGIT_TRANSLATION = {}
for _i in range(10):
    _DIGIT_TRANSLATION[0x06F0 + _i] = str(_i)  # Eastern Arabic (Urdu) ۰-۹
    _DIGIT_TRANSLATION[0x0660 + _i] = str(_i)  # Arabic-Indic ٠-٩


def normalize_digits(text: str) -> str:
    return text.translate(_DIGIT_TRANSLATION)


def _context_hit(match: re.Match, context: str, keywords: tuple[str, ...], window: int = 60) -> str:
    """Return the first context keyword found near the match, else ''."""
    if not keywords:
        return ""
    start = max(0, match.start() - window)
    end = min(len(context), match.end() + window)
    # context may be the same string as the unit; align by searching
    # around the matched text occurrence.
    needle = match.group(0)
    pos = context.find(needle, max(0, match.start() - 5))
    if pos == -1:
        pos = match.start()
    start = max(0, pos - window)
    end = min(len(context), pos + len(needle) + window)
    window_text = context[start:end].lower()
    for kw in keywords:
        if kw.lower() in window_text:
            return kw
    return ""


def _boost(base: float, hit: str, amount: float = 0.15) -> float:
    return min(0.99, base + amount) if hit else base


# ---------------------------------------------------------------- handlers

def h_cnic_hyphenated(m, text, ctx):
    digits = "".join(ch for ch in m.group(0) if ch.isdigit())
    delta, notes = cnic_plausibility(digits)
    hit = _context_hit(m, ctx, ("cnic", "nadra", "identity", "شناخت", "قومی شناختی"))
    conf = _boost(0.90 + delta, hit, 0.08)
    if conf < 0.40:
        return None
    ev = "CNIC #####-#######-# format; " + "; ".join(notes)
    if hit:
        ev += f"; context keyword '{hit}' nearby"
    return round(min(conf, 0.99), 2), ev, None, None


def h_cnic_unhyphenated(m, text, ctx):
    digits = m.group(0)
    delta, notes = cnic_plausibility(digits)
    if len(set(digits)) == 1 or digits[0] == "0":
        return None
    hit = _context_hit(m, ctx, ("cnic", "nadra", "identity card", "شناخت", "قومی شناختی"))
    conf = 0.55 + delta
    if hit:
        conf += 0.35
        notes.append(f"context keyword '{hit}' nearby")
    else:
        notes.append("no CNIC context keyword nearby (bare 13-digit number)")
    # A 13-digit unix-millisecond timestamp is a common false positive.
    if _context_hit(m, ctx, ("timestamp", "epoch", "unix", "millis")):
        conf -= 0.30
        notes.append("timestamp context lowers confidence")
    if conf < 0.35:
        return None
    return round(min(conf, 0.99), 2), "13-digit CNIC candidate; " + "; ".join(notes), None, None


def h_mobile_national(m, text, ctx):
    digits = "".join(ch for ch in m.group(0) if ch.isdigit())
    if not mobile_plausible(digits):
        return None
    hit = _context_hit(m, ctx, ("mobile", "phone", "whatsapp", "contact", "موبائل", "فون", "رابطہ"))
    conf = _boost(0.88, hit, 0.08)
    ev = f"Pakistani mobile 03XX-XXXXXXX; operator prefix {digits[:4]} recognised"
    if hit:
        ev += f"; context keyword '{hit}' nearby"
    return round(conf, 2), ev, None, None


def h_mobile_international(m, text, ctx):
    digits = "".join(ch for ch in m.group(0) if ch.isdigit())
    national = "0" + digits[2:] if digits.startswith("92") else digits
    if digits.startswith("0092"):
        national = "0" + digits[4:]
    if not mobile_plausible(national):
        return None
    return 0.93, f"Pakistani mobile in +92 international format; national form {national[:4]}-***{national[-4:]}", None, None


def h_landline(m, text, ctx):
    area = m.group(0)[:3]
    if area not in PK_LANDLINE_AREAS:
        return None
    hit = _context_hit(m, ctx, ("ptcl", "landline", "phone", "tel", "فون", "لینڈ لائن"))
    conf = _boost(0.60, hit, 0.20)
    ev = f"PTCL-style landline; area code {area} recognised"
    if hit:
        ev += f"; context keyword '{hit}' nearby"
    return round(conf, 2), ev, None, None


def _iban_pk_parts(value: str):
    compact = "".join(value.split()).upper()
    return compact, compact[4:8]


def h_iban_pk_valid(m, text, ctx):
    compact, bank = _iban_pk_parts(m.group(0))
    if not iban_mod97_valid(compact):
        return None  # PI-007 handles the invalid-checksum case
    conf = 0.97 if bank in PK_BANK_CODES else 0.90
    ev = f"PK IBAN structure PK##+bank+16 digits; mod-97 checksum VALID; bank code {bank}"
    ev += " (known bank)" if bank in PK_BANK_CODES else " (bank code not in known list)"
    return conf, ev, None, None


def h_iban_pk_invalid(m, text, ctx):
    compact, bank = _iban_pk_parts(m.group(0))
    if iban_mod97_valid(compact):
        return None  # PI-006 already covers it
    return 0.55, f"PK IBAN shape present but mod-97 checksum INVALID; bank code {bank}; possible typo or fake account number", None, None


def h_iban_generic(m, text, ctx):
    compact = "".join(m.group(0).split()).upper()
    if compact.startswith("PK"):
        return None
    if not (15 <= len(compact) <= 34):
        return None
    if not iban_mod97_valid(compact):
        return None
    return 0.95, f"Generic IBAN ({compact[:2]}); mod-97 checksum VALID; length {len(compact)}", None, None


def h_email(m, text, ctx):
    hit = _context_hit(m, ctx, ("email", "mail", "contact", "ای میل"))
    return round(_boost(0.92, hit, 0.05), 2), "Email address pattern with valid domain structure", None, None


def _card_candidate(m):
    raw = m.group(0)
    digits = "".join(ch for ch in raw if ch.isdigit())
    has_sep = any(ch in raw for ch in " -")
    return raw, digits, has_sep


def h_card_valid(m, text, ctx):
    raw, digits, has_sep = _card_candidate(m)
    if not (13 <= len(digits) <= 19):
        return None
    hit = _context_hit(m, ctx, ("card", "visa", "mastercard", "amex", "credit", "debit", "کارڈ"))
    # A bare contiguous 13-digit string is far more likely a CNIC.
    if len(digits) == 13 and not has_sep and not hit:
        return None
    if not luhn_valid(digits):
        return None
    conf = _boost(0.93, hit, 0.05)
    return round(conf, 2), f"Payment card candidate; Luhn checksum VALID; brand {card_brand(digits)}; {len(digits)} digits", None, None


def h_card_invalid(m, text, ctx):
    raw, digits, has_sep = _card_candidate(m)
    if not (13 <= len(digits) <= 19):
        return None
    hit = _context_hit(m, ctx, ("card", "visa", "mastercard", "amex", "credit", "debit", "کارڈ"))
    if not hit:
        return None
    if luhn_valid(digits):
        return None  # PI-010 covers it
    return 0.55, f"Card-like number near '{hit}' but Luhn checksum INVALID; possible typo/test number", None, None


def h_ipv4(m, text, ctx):
    parts = m.group(0).split(".")
    if any(int(p) > 255 for p in parts):
        return None
    if any(len(p) > 1 and p.startswith("0") for p in parts):
        conf, note = 0.45, "leading zeros suggest a version string, not an IP"
    else:
        conf, note = 0.75, "all four octets in 0-255 range"
    if _context_hit(m, ctx, ("version", "ver.", "release", "build")):
        conf -= 0.35
        note += "; version context nearby"
    if conf < 0.30:
        return None
    return round(conf, 2), f"IPv4 address; {note}", None, None


def h_ipv6(m, text, ctx):
    try:
        ipaddress.IPv6Address(m.group(0))
    except ValueError:
        return None
    return 0.85, "IPv6 address validated with ipaddress module", None, None


def h_url_credentials(m, text, ctx):
    return 0.96, "URL embeds user:password credentials before the host", None, None


def h_aws_key(m, text, ctx):
    return 0.95, "AWS access key ID prefix (AKIA/ASIA/ABIA/ACCA) + 16 chars", None, None


def h_jwt(m, text, ctx):
    header = m.group(0).split(".")[0]
    note = "three base64url segments, header starts with eyJ"
    conf = 0.85
    try:
        padded = header + "=" * (-len(header) % 4)
        decoded = base64.urlsafe_b64decode(padded).decode("utf-8", "ignore")
        if '"alg"' in decoded or '"typ"' in decoded:
            conf = 0.96
            note += "; header decodes to JSON with alg/typ"
    except Exception:
        pass
    return conf, f"JSON Web Token; {note}", None, None


def h_private_key(m, text, ctx):
    return 0.99, "PEM private-key header found; treat as compromised secret material", None, None


def h_secret_assignment(m, text, ctx):
    value = m.group(2)
    if value.lower() in {"true", "false", "null", "none", "changeme", "example", "test", "placeholder"}:
        return None
    if len(value) < 4:
        return None
    span = (m.start(2), m.end(2))
    return 0.90, f"Secret assigned to '{m.group(1)}' in plain text", span, value


def h_passport(m, text, ctx):
    hit = _context_hit(m, ctx, ("passport", "پاسپورٹ"))
    if not hit:
        return None
    return 0.88, f"Pakistani passport format (2 letters + 7 digits) with '{hit}' context nearby", None, None


def h_ntn(m, text, ctx):
    hit = _context_hit(m, ctx, ("ntn", "tax", "fbr", "ٹیکس"))
    if not hit:
        return None
    return 0.85, f"National Tax Number format XXXXXXX-X with '{hit}' context nearby", None, None


def h_dob(m, text, ctx):
    hit = _context_hit(m, ctx, ("dob", "date of birth", "birth", "born", "پیدائش"))
    if not hit:
        return None
    return 0.80, f"Date of birth with '{hit}' context nearby", None, None


def h_prefixed_token(m, text, ctx):
    return 0.95, "Known API-token prefix (sk-/ghp_/github_pat_/xox/glpat/AIza)", None, None


RULES: list[Rule] = [
    Rule("PI-001", "cnic_hyphenated", "CNIC", "high", "قومی شناختی کارڈ",
         "Pakistani CNIC in #####-#######-# hyphenated format with plausibility heuristics.",
         re.compile(r"\b\d{5}[- ]\d{7}[- ]\d\b"), h_cnic_hyphenated, priority=80),
    Rule("PI-002", "cnic_unhyphenated", "CNIC", "high", "قومی شناختی کارڈ (بغیر ڈیش)",
         "13-digit CNIC without hyphens; confidence rises sharply with CNIC/NADRA context.",
         re.compile(r"(?<!\d)\d{13}(?!\d)"), h_cnic_unhyphenated, priority=60),
    Rule("PI-003", "pk_mobile_national", "PK_MOBILE", "medium", "پاکستانی موبائل نمبر",
         "Pakistani mobile in national 03XX-XXXXXXX format with operator-prefix validation.",
         re.compile(r"(?<!\d)03\d{2}[- ]?\d{3}[- ]?\d{4}(?!\d)"), h_mobile_national, priority=65),
    Rule("PI-004", "pk_mobile_international", "PK_MOBILE", "medium", "پاکستانی موبائل (بین الاقوامی)",
         "Pakistani mobile in +92 / 0092 international format.",
         re.compile(r"(?:\+92|0092)[- ]?3\d{2}[- ]?\d{3}[- ]?\d{4}(?!\d)"), h_mobile_international, priority=70),
    Rule("PI-005", "pk_landline", "PK_LANDLINE", "low", "لینڈ لائن نمبر",
         "PTCL-style landline with a recognised Pakistani area code.",
         re.compile(r"(?<!\d)0\d{2}[- ]\d{6,8}(?!\d)"), h_landline, priority=40),
    Rule("PI-006", "iban_pk_valid", "IBAN_PK", "high", "بینک اکاؤنٹ (IBAN پاکستان)",
         "Pakistani IBAN (PK## + 4-letter bank code + 16 digits) with a valid mod-97 checksum.",
         re.compile(r"\bPK\d{2}[ ]?[A-Z]{4}(?:[ ]?\d{4}){4}\b", re.IGNORECASE), h_iban_pk_valid, priority=85),
    Rule("PI-007", "iban_pk_invalid_checksum", "IBAN_PK", "medium", "بینک اکاؤنٹ (غلط چیک سم)",
         "PK IBAN shape whose mod-97 checksum fails — possible typo or fabricated account.",
         re.compile(r"\bPK\d{2}[ ]?[A-Z]{4}(?:[ ]?\d{4}){4}\b", re.IGNORECASE), h_iban_pk_invalid, priority=30),
    Rule("PI-008", "iban_generic_valid", "IBAN", "high", "بین الاقوامی IBAN",
         "Non-PK IBAN with a valid mod-97 checksum.",
         re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b"), h_iban_generic, priority=75),
    Rule("PI-009", "email", "EMAIL", "medium", "ای میل ایڈریس",
         "Email address.",
         re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), h_email, priority=70),
    Rule("PI-010", "credit_card_luhn_valid", "CREDIT_CARD", "high", "کریڈٹ / ڈیبٹ کارڈ",
         "Payment-card number (13-19 digits) passing the Luhn checksum.",
         re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"), h_card_valid, priority=82),
    Rule("PI-011", "credit_card_luhn_invalid", "CREDIT_CARD", "low", "کارڈ (غلط چیک سم)",
         "Card-like number near card keywords that fails Luhn — possible typo or test number.",
         re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"), h_card_invalid, priority=25),
    Rule("PI-012", "ipv4", "IPV4", "low", "آئی پی ایڈریس (IPv4)",
         "IPv4 address with octet-range validation.",
         re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"), h_ipv4, priority=35),
    Rule("PI-013", "ipv6", "IPV6", "low", "آئی پی ایڈریس (IPv6)",
         "IPv6 address validated with the ipaddress module.",
         re.compile(r"\b[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}\b"), h_ipv6, priority=38),
    Rule("PI-014", "url_credentials", "URL_CREDENTIALS", "critical", "یو آر ایل میں پاس ورڈ",
         "URL with embedded user:password credentials.",
         re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s/@:]+:[^\s/@]+@[^\s/]+"), h_url_credentials, priority=92),
    Rule("PI-015", "aws_access_key", "AWS_KEY", "critical", "AWS خفیہ کلید",
         "AWS access key ID (AKIA/ASIA/ABIA/ACCA prefix).",
         re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"), h_aws_key, priority=90),
    Rule("PI-016", "jwt_token", "JWT", "critical", "JWT ٹوکن",
         "JSON Web Token (eyJ... three-segment base64url).",
         re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), h_jwt, priority=90),
    Rule("PI-017", "private_key_header", "PRIVATE_KEY", "critical", "نجی کلید (Private Key)",
         "PEM private-key header.",
         re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----"), h_private_key, priority=99),
    Rule("PI-018", "secret_assignment", "SECRET", "critical", "سادہ متن میں خفیہ معلومات",
         "password / api_key / secret / token assigned a plain-text value.",
         re.compile(r"(?i)\b(password|passwd|pwd|api[_-]?key|secret|token|access[_-]?key|private[_-]?key)\b\s*[:=]\s*[\"']?([^\s\"',;]{4,})"), h_secret_assignment, priority=88),
    Rule("PI-019", "pk_passport", "PK_PASSPORT", "high", "پاکستانی پاسپورٹ نمبر",
         "Pakistani passport number (2 letters + 7 digits) with passport context.",
         re.compile(r"\b[A-Z]{2}\d{7}\b"), h_passport, priority=55),
    Rule("PI-020", "pk_ntn", "PK_NTN", "medium", "ٹیکس نمبر (NTN)",
         "National Tax Number (XXXXXXX-X) with tax/FBR context.",
         re.compile(r"\b\d{7}-\d\b"), h_ntn, priority=50),
    Rule("PI-021", "date_of_birth", "DATE_OF_BIRTH", "medium", "تاریخ پیدائش",
         "Date of birth (DD/MM/YYYY, DD-MM-YYYY or YYYY-MM-DD) with birth context.",
         re.compile(r"\b(?:(?:0?[1-9]|[12]\d|3[01])[/-](?:0?[1-9]|1[0-2])[/-](?:19|20)\d{2}|(?:19|20)\d{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01]))\b"), h_dob, priority=48),
    Rule("PI-022", "prefixed_api_token", "API_TOKEN", "critical", "API ٹوکن",
         "API token with a known prefix (sk-, ghp_, github_pat_, xox-, glpat-, AIza).",
         re.compile(r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|glpat-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,})\b"), h_prefixed_token, priority=91),
]

RULES_BY_ID = {r.rule_id: r for r in RULES}


def scan_unit(
    text: str,
    *,
    context: str = "",
    file: str = "<text>",
    line: int = 1,
    column_offset: int = 0,
    min_confidence: float = 0.50,
    rule_ids: Optional[set[str]] = None,
    extra: Optional[dict] = None,
) -> list[Finding]:
    """Scan one text unit (line, CSV cell, JSON string value)."""
    ctx = normalize_digits(context or text)
    norm_text = normalize_digits(text)
    candidates: list[tuple[int, Finding]] = []
    for rule in RULES:
        if rule_ids is not None and rule.rule_id not in rule_ids:
            continue
        for m in rule.pattern.finditer(norm_text):
            result = rule.handler(m, norm_text, ctx)
            if result is None:
                continue
            conf, evidence, span, display = result
            if conf < min_confidence:
                continue
            start, end = span if span else (m.start(), m.end())
            value = display if display is not None else norm_text[start:end]
            finding = Finding(
                rule_id=rule.rule_id,
                rule_name=rule.name,
                entity_type=rule.entity_type,
                severity=rule.severity,
                confidence=round(conf, 2),
                matched_text=value,
                masked_text=mask_value(rule.entity_type, value),
                file=file,
                line=line,
                column=column_offset + start + 1,
                evidence=evidence,
                start=start,
                end=end,
                extra=dict(extra or {}),
            )
            candidates.append((rule.priority, finding))
    # Overlap resolution: higher priority, then confidence, then length.
    candidates.sort(key=lambda p: (p[0], p[1].confidence, p[1].end - p[1].start), reverse=True)
    accepted: list[Finding] = []
    occupied: list[tuple[int, int]] = []
    for _prio, finding in candidates:
        if any(finding.start < o_end and finding.end > o_start for o_start, o_end in occupied):
            continue
        accepted.append(finding)
        occupied.append((finding.start, finding.end))
    accepted.sort(key=lambda f: f.start)
    return accepted
