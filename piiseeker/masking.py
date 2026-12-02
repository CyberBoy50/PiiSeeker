"""Masking helpers: turn a raw match into a safe display version."""

from __future__ import annotations


def mask_generic(value: str, keep_start: int = 2, keep_end: int = 2) -> str:
    if len(value) <= keep_start + keep_end:
        return "*" * len(value)
    return value[:keep_start] + "*" * (len(value) - keep_start - keep_end) + value[-keep_end:]


def mask_cnic(value: str) -> str:
    digits = "".join(ch for ch in value if ch.isdigit())
    if len(digits) == 13:
        return f"{digits[:5]}-*******-{digits[-1]}"
    return mask_generic(value)


def mask_mobile(value: str) -> str:
    digits = "".join(ch for ch in value if ch.isdigit())
    if digits.startswith("0092") and len(digits) == 14:
        digits = "0" + digits[4:]
    elif digits.startswith("92") and len(digits) == 12:
        digits = "0" + digits[2:]
    if len(digits) >= 7:
        return f"{digits[:4]}-***{digits[-4:]}"
    return mask_generic(value)


def mask_landline(value: str) -> str:
    digits = "".join(ch for ch in value if ch.isdigit())
    if len(digits) >= 7:
        return f"{digits[:3]}-****{digits[-4:]}"
    return mask_generic(value)


def mask_iban(value: str) -> str:
    compact = "".join(value.split()).upper()
    if len(compact) > 8:
        return f"{compact[:4]} **** **** **** {compact[-4:]}"
    return mask_generic(compact)


def mask_email(value: str) -> str:
    if "@" not in value:
        return mask_generic(value)
    local, domain = value.split("@", 1)
    shown = local[:1] if local else ""
    return f"{shown}***@{domain}"


def mask_card(value: str) -> str:
    digits = "".join(ch for ch in value if ch.isdigit())
    if len(digits) >= 4:
        return f"**** **** **** {digits[-4:]}"
    return "****"


def mask_ip(value: str) -> str:
    if "." in value:  # IPv4
        parts = value.split(".")
        if len(parts) == 4:
            return f"{parts[0]}.***.***.{parts[3]}"
    if ":" in value:  # IPv6
        parts = value.split(":")
        return ":".join(parts[:2] + ["****"] + parts[-1:])
    return mask_generic(value)


def mask_secret(value: str) -> str:
    if len(value) <= 4:
        return "****"
    return f"{value[:2]}****{value[-2:]}"


def mask_url_credentials(value: str) -> str:
    if "://" in value and "@" in value:
        scheme, rest = value.split("://", 1)
        creds, host = rest.rsplit("@", 1)
        user = creds.split(":", 1)[0]
        return f"{scheme}://{user[:1]}***:****@{host}"
    return mask_generic(value)


_MASKERS = {
    "CNIC": mask_cnic,
    "PK_MOBILE": mask_mobile,
    "PK_LANDLINE": mask_landline,
    "IBAN_PK": mask_iban,
    "IBAN": mask_iban,
    "EMAIL": mask_email,
    "CREDIT_CARD": mask_card,
    "IPV4": mask_ip,
    "IPV6": mask_ip,
    "URL_CREDENTIALS": mask_url_credentials,
    "AWS_KEY": mask_secret,
    "JWT": mask_secret,
    "PRIVATE_KEY": lambda v: "-----BEGIN **** PRIVATE KEY-----",
    "SECRET": mask_secret,
    "API_TOKEN": mask_secret,
    "PK_PASSPORT": mask_generic,
    "PK_NTN": mask_generic,
    "DATE_OF_BIRTH": lambda v: "**/**/****" if "/" in v else mask_generic(v),
}


def mask_value(entity_type: str, value: str) -> str:
    fn = _MASKERS.get(entity_type, mask_generic)
    try:
        return fn(value)
    except Exception:  # never let masking crash a scan
        return "*" * min(len(value), 12)
