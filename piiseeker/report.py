"""Bilingual (Urdu/English) findings reports."""

from __future__ import annotations

import json
from collections import Counter

from . import __version__
from .models import SEVERITY_ORDER, SEVERITY_URDU
from .recognizers import RULES_BY_ID
from .scanner import ScanResult


def summarise(results: list[ScanResult]) -> dict:
    findings = [f for r in results for f in r.findings]
    by_type = Counter(f.entity_type for f in findings)
    by_severity = Counter(f.severity for f in findings)
    by_rule = Counter(f.rule_id for f in findings)
    max_severity = None
    if findings:
        max_severity = max(findings, key=lambda f: f.severity_rank).severity
    return {
        "files_scanned": len(results),
        "files_with_findings": sum(1 for r in results if r.findings),
        "total_findings": len(findings),
        "by_type": dict(by_type.most_common()),
        "by_severity": {k: by_severity.get(k, 0) for k in ("critical", "high", "medium", "low")},
        "by_rule": dict(sorted(by_rule.items())),
        "max_severity": max_severity,
        "errors": [{"file": r.file, "error": r.error} for r in results if r.error],
    }


def render_text_report(results: list[ScanResult]) -> str:
    summary = summarise(results)
    lines: list[str] = []
    lines.append("=" * 72)
    lines.append(f"PiiSeeker v{__version__} — حساس معلومات کی رپورٹ / Sensitive Information Report")
    lines.append("=" * 72)
    lines.append("")
    lines.append("خلاصہ / Summary")
    lines.append("-" * 72)
    lines.append(f"جانچی گئی فائلیں / Files scanned:        {summary['files_scanned']}")
    lines.append(f"نتائج والی فائلیں / Files with findings: {summary['files_with_findings']}")
    lines.append(f"کل نتائج / Total findings:              {summary['total_findings']}")
    if summary["max_severity"]:
        ms = summary["max_severity"]
        lines.append(f"سب سے زیادہ شدت / Highest severity:    {ms} ({SEVERITY_URDU[ms]})")
    lines.append("")
    lines.append("شدت کے مطابق / By severity:")
    for sev in ("critical", "high", "medium", "low"):
        lines.append(f"  {sev:<9} ({SEVERITY_URDU[sev]}): {summary['by_severity'][sev]}")
    lines.append("")
    if summary["by_type"]:
        lines.append("قسم کے مطابق / By type:")
        for entity, count in summary["by_type"].items():
            urdu = next((r.urdu_name for r in RULES_BY_ID.values() if r.entity_type == entity), "")
            lines.append(f"  {entity:<18} {urdu}: {count}")
        lines.append("")
    if summary["total_findings"] == 0:
        lines.append("کوئی حساس معلومات نہیں ملی۔ / No sensitive information found.")
    else:
        lines.append("تفصیلات / Findings detail")
        lines.append("-" * 72)
        for result in results:
            if not result.findings:
                continue
            lines.append(f"\nفائل / File: {result.file}  ({result.format})")
            for f in sorted(result.findings, key=lambda x: (x.line, x.column)):
                rule = RULES_BY_ID.get(f.rule_id)
                urdu = rule.urdu_name if rule else ""
                loc = f"{f.file}:{f.line}:{f.column}"
                extra_bits = []
                if "json_path" in f.extra:
                    extra_bits.append(f"JSON path {f.extra['json_path']}")
                if "csv_field" in f.extra:
                    extra_bits.append(f"CSV field '{f.extra['csv_field']}' (column {f.extra['csv_column']})")
                lines.append(
                    f"  [{f.rule_id}] {f.entity_type} ({urdu}) — شدت/severity: {f.severity} ({SEVERITY_URDU[f.severity]}), "
                    f"اعتماد/confidence: {f.confidence:.2f}"
                )
                lines.append(f"    مقام / Location: {loc}" + (f"  [{'; '.join(extra_bits)}]" if extra_bits else ""))
                lines.append(f"    چھپائی ہوئی قدر / Masked value: {f.masked_text}")
                lines.append(f"    ثبوت / Evidence: {f.evidence}")
    if summary["errors"]:
        lines.append("\nخرابیاں / Errors & skipped files")
        lines.append("-" * 72)
        for err in summary["errors"]:
            lines.append(f"  {err['file']}: {err['error']}")
    lines.append("")
    lines.append("نوٹ: اصل اقدار رپورٹ میں چھپائی گئی ہیں۔ / Note: raw values are masked in this report.")
    lines.append("صرف اپنی یا اجازت یافتہ معلومات جانچیں۔ / Only scan data you own or have permission to process.")
    return "\n".join(lines) + "\n"


def render_json_report(results: list[ScanResult], include_raw: bool = False) -> str:
    payload = {
        "tool": "PiiSeeker",
        "version": __version__,
        "summary": summarise(results),
        "files": [
            {
                "file": r.file,
                "format": r.format,
                "error": r.error,
                "findings": [f.to_dict(include_raw=include_raw) for f in r.findings],
            }
            for r in results
        ],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"


def render_rules() -> str:
    lines = [f"PiiSeeker rules / قواعد ({len(RULES_BY_ID)} rules)", "-" * 72]
    for rule in RULES_BY_ID.values():
        lines.append(f"{rule.rule_id}  {rule.name:<28} {rule.entity_type:<16} severity={rule.severity}")
        lines.append(f"        {rule.urdu_name} — {rule.description}")
    return "\n".join(lines) + "\n"
