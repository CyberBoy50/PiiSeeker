"""Core data model for PiiSeeker findings."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

SEVERITY_URDU = {
    "critical": "انتہائی اہم",
    "high": "زیادہ",
    "medium": "درمیانی",
    "low": "کم",
}


@dataclass
class Finding:
    """One detected piece of sensitive information."""

    rule_id: str
    rule_name: str
    entity_type: str
    severity: str
    confidence: float
    matched_text: str
    masked_text: str
    file: str
    line: int
    column: int
    evidence: str
    start: int = 0  # char offset within the scanned unit (line/cell/value)
    end: int = 0
    context_hint: str = ""
    extra: dict = field(default_factory=dict)

    def to_dict(self, include_raw: bool = False) -> dict:
        """Serialise for reports. Raw match is masked by default."""
        data = asdict(self)
        if not include_raw:
            data["matched_text"] = self.masked_text
        data.pop("start", None)
        data.pop("end", None)
        return data

    @property
    def severity_rank(self) -> int:
        return SEVERITY_ORDER.get(self.severity, 0)
