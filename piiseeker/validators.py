"""Checksum and structural validators used by the recognizers.

All functions are pure and standard-library only.
"""

from __future__ import annotations


def luhn_valid(digits: str) -> bool:
    """Return True when the digit string passes the Luhn checksum."""
    digits = "".join(ch for ch in digits if ch.isdigit())
    if len(digits) < 13:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def iban_mod97_valid(iban: str) -> bool:
    """Return True when the IBAN passes the ISO 13616 mod-97 check."""
    compact = "".join(iban.split()).upper()
    if len(compact) < 15 or not compact[:2].isalpha() or not compact[2:4].isdigit():
        return False
    rearranged = compact[4:] + compact[:4]
    numeric = ""
    for ch in rearranged:
        if ch.isalpha():
            numeric += str(ord(ch) - 55)
        elif ch.isdigit():
            numeric += ch
        else:
            return False
    return int(numeric) % 97 == 1


# Well-known Pakistani bank codes used in PK IBANs (partial list).
# An unknown code does not invalidate a checksum-valid IBAN; it only
# slightly lowers confidence.
PK_BANK_CODES = {
    "ABPA", "ALFH", "BAFL", "BAHL", "BKIP", "BNPA", "CITI", "DEUT",
    "DIBP", "FAAL", "HABB", "JSBL", "KASB", "MCBA", "MEZN", "MUCB",
    "NBPA", "SAMB", "SCBL", "SIND", "SONE", "SUMB", "UBIL", "UNIL",
    "ASCM", "BIPB", "BOKP", "FMBL", "HMBL", "ICBK", "MPBL", "NRSP",
    "SMBL", "TMFB", "ZARL", "AIBK", "AMNB", "ATBA", "BBPA", "BOPB",
}

# Pakistani mobile operator prefixes (first 4 digits, national format).
PK_MOBILE_PREFIXES = {f"03{i}{j}" for i in range(5) for j in range(10)} | {"0355"}

# Common PTCL landline area codes.
PK_LANDLINE_AREAS = {
    "021", "022", "023", "024", "025", "026", "027", "028", "029",
    "040", "041", "042", "043", "044", "045", "046", "047", "048",
    "049", "050", "051", "052", "053", "054", "055", "056", "057",
    "058", "059", "060", "061", "062", "063", "064", "065", "066",
    "067", "068", "069", "071", "072", "073", "074", "075", "076",
    "077", "078", "079", "081", "082", "083", "084", "085", "086",
    "087", "091", "092", "093", "094", "095", "096", "097", "098", "099",
}


def cnic_plausibility(digits: str) -> tuple[float, list[str]]:
    """Score a 13-digit string as a CNIC. Returns (delta, notes).

    CNIC structure: 5-digit locality (first digit = province/region
    1-8), 7-digit serial, 1 gender digit (odd/even, never 0 in
    practice). Synthetic sequential serials are only lightly
    penalised so test values still flag.
    """
    notes: list[str] = []
    delta = 0.0
    if len(digits) != 13 or not digits.isdigit():
        return -1.0, ["not 13 digits"]
    if digits[0] in "12345678":
        delta += 0.05
        notes.append(f"province digit {digits[0]} plausible")
    else:
        delta -= 0.30
        notes.append(f"province digit {digits[0]} implausible")
    if digits[5:12] == "0000000":
        delta -= 0.25
        notes.append("serial block all zeros")
    if len(set(digits)) == 1:
        delta -= 0.40
        notes.append("all digits identical")
    if digits[-1] == "0":
        delta -= 0.10
        notes.append("gender digit 0 unusual")
    else:
        notes.append("gender digit odd/even present")
    if digits[5:12] in ("1234567", "7654321"):
        delta -= 0.05
        notes.append("serial looks sequential/synthetic")
    return delta, notes


def mobile_plausible(digits: str) -> bool:
    """digits in national form: 03XXXXXXXXX (11 digits)."""
    if len(digits) != 11 or not digits.startswith("03"):
        return False
    return digits[:4] in PK_MOBILE_PREFIXES


def card_brand(digits: str) -> str:
    if digits.startswith("4"):
        return "Visa"
    if digits[:2] in {"51", "52", "53", "54", "55"} or digits[:4].isdigit() and 2221 <= int(digits[:4]) <= 2720:
        return "Mastercard"
    if digits[:2] in {"34", "37"}:
        return "Amex"
    if digits.startswith("6"):
        return "Discover/UnionPay"
    return "unknown"
