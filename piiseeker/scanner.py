"""File scanning (text / CSV / JSON) and redaction output."""

from __future__ import annotations

import csv
import io
import json
import os
from dataclasses import dataclass, field
from typing import Optional

from .models import Finding
from .recognizers import scan_unit

MAX_FILE_BYTES = 10 * 1024 * 1024
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules"}


@dataclass
class ScanResult:
    file: str
    format: str = "text"
    findings: list[Finding] = field(default_factory=list)
    error: str = ""


def detect_format(path: str, content: str, forced: str = "auto") -> str:
    if forced != "auto":
        return forced
    suffix = os.path.splitext(path)[1].lower()
    if suffix == ".csv":
        return "csv"
    if suffix == ".json":
        return "json"
    stripped = content.lstrip()
    if stripped[:1] in "{[":
        try:
            json.loads(content)
            return "json"
        except (ValueError, TypeError):
            pass
    return "text"


def _redact_span_text(text: str, findings: list[Finding], mode: str) -> str:
    out = text
    for f in sorted(findings, key=lambda x: x.start, reverse=True):
        replacement = f.masked_text if mode == "mask" else f"[REDACTED:{f.entity_type}]"
        out = out[: f.start] + replacement + out[f.end :]
    return out


def scan_text_content(content: str, *, file: str, min_confidence: float, rule_ids) -> tuple[list[Finding], str]:
    findings: list[Finding] = []
    redacted_lines: list[str] = []
    lines = content.splitlines(keepends=True)
    for idx, raw_line in enumerate(lines, start=1):
        line = raw_line.rstrip("\r\n")
        newline = raw_line[len(line) :]
        unit_findings = scan_unit(line, context=line, file=file, line=idx,
                                  min_confidence=min_confidence, rule_ids=rule_ids)
        findings.extend(unit_findings)
        redacted_lines.append(_redact_span_text(line, unit_findings, "mask") + newline)
    return findings, "".join(redacted_lines)


def redact_text_content(content: str, *, file: str, min_confidence: float, rule_ids, mode: str) -> tuple[list[Finding], str]:
    findings: list[Finding] = []
    out_lines: list[str] = []
    for idx, raw_line in enumerate(content.splitlines(keepends=True), start=1):
        line = raw_line.rstrip("\r\n")
        newline = raw_line[len(line) :]
        unit_findings = scan_unit(line, context=line, file=file, line=idx,
                                  min_confidence=min_confidence, rule_ids=rule_ids)
        findings.extend(unit_findings)
        out_lines.append(_redact_span_text(line, unit_findings, mode) + newline)
    return findings, "".join(out_lines)


def scan_csv_content(content: str, *, file: str, min_confidence: float, rule_ids, mode: Optional[str] = None) -> tuple[list[Finding], str]:
    findings: list[Finding] = []
    reader = csv.reader(io.StringIO(content))
    rows = list(reader)
    header = rows[0] if rows else []
    out_rows: list[list[str]] = []
    for r_idx, row in enumerate(rows, start=1):
        out_row: list[str] = []
        for c_idx, cell in enumerate(row):
            field_name = header[c_idx] if c_idx < len(header) else f"col{c_idx + 1}"
            cell_findings = scan_unit(
                cell, context=f"{field_name}: {cell}", file=file, line=r_idx,
                column_offset=0, min_confidence=min_confidence, rule_ids=rule_ids,
                extra={"csv_field": field_name, "csv_column": c_idx + 1},
            )
            for f in cell_findings:
                f.column = c_idx + 1
            findings.extend(cell_findings)
            out_row.append(_redact_span_text(cell, cell_findings, mode) if mode else cell)
        out_rows.append(out_row)
    buf = io.StringIO()
    csv.writer(buf).writerows(out_rows)
    return findings, buf.getvalue()


def _json_line_col(raw: str, value: str) -> tuple[int, int]:
    pos = raw.find(value)
    if pos == -1:
        pos = raw.find(json.dumps(value, ensure_ascii=False)[1:-1])
    if pos == -1:
        return 1, 1
    line = raw.count("\n", 0, pos) + 1
    col = pos - raw.rfind("\n", 0, pos)
    return line, col


def scan_json_content(content: str, *, file: str, min_confidence: float, rule_ids, mode: Optional[str] = None) -> tuple[list[Finding], str]:
    data = json.loads(content)
    findings: list[Finding] = []

    def walk(node, path: str, key_hint: str = ""):
        if isinstance(node, dict):
            new = {}
            for key, val in node.items():
                key_findings = scan_unit(key, context=f"{key}: {val}" if isinstance(val, str) else key,
                                         file=file, line=1, min_confidence=min_confidence,
                                         rule_ids=rule_ids, extra={"json_path": f"{path}(key)"})
                for f in key_findings:
                    f.line, f.column = _json_line_col(content, key)
                findings.extend(key_findings)
                new_key = _redact_span_text(key, key_findings, mode) if mode else key
                new[new_key] = walk(val, f"{path}.{key}", key_hint=key)
            return new
        if isinstance(node, list):
            return [walk(v, f"{path}[{i}]", key_hint=key_hint) for i, v in enumerate(node)]
        if isinstance(node, str):
            unit = scan_unit(node, context=f"{key_hint}: {node}" if key_hint else node, file=file, line=1,
                             min_confidence=min_confidence, rule_ids=rule_ids,
                             extra={"json_path": path})
            for f in unit:
                f.line, f.column = _json_line_col(content, node)
            findings.extend(unit)
            return _redact_span_text(node, unit, mode) if mode else node
        if isinstance(node, int) and not isinstance(node, bool):
            text_value = str(node)
            unit = scan_unit(text_value, context=f"{key_hint}: {text_value}" if key_hint else text_value,
                             file=file, line=1, min_confidence=min_confidence, rule_ids=rule_ids,
                             extra={"json_path": path, "json_numeric": True})
            for f in unit:
                f.line, f.column = _json_line_col(content, text_value)
            findings.extend(unit)
            if mode and unit:
                return _redact_span_text(text_value, unit, mode)
            return node
        return node

    redacted = walk(data, "$")
    return findings, json.dumps(redacted, ensure_ascii=False, indent=2) + "\n"


def process_content(content: str, *, file: str, fmt: str, min_confidence: float, rule_ids, redact_mode: Optional[str]) -> tuple[list[Finding], str]:
    if fmt == "csv":
        return scan_csv_content(content, file=file, min_confidence=min_confidence, rule_ids=rule_ids, mode=redact_mode)
    if fmt == "json":
        return scan_json_content(content, file=file, min_confidence=min_confidence, rule_ids=rule_ids, mode=redact_mode)
    if redact_mode:
        return redact_text_content(content, file=file, min_confidence=min_confidence, rule_ids=rule_ids, mode=redact_mode)
    findings, _ = scan_text_content(content, file=file, min_confidence=min_confidence, rule_ids=rule_ids)
    return findings, content


def scan_file(path: str, *, min_confidence: float = 0.50, rule_ids=None, forced_format: str = "auto",
              redact_mode: Optional[str] = None, redact_dir: Optional[str] = None,
              in_place: bool = False) -> ScanResult:
    result = ScanResult(file=path)
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        result.error = str(exc)
        return result
    if size > MAX_FILE_BYTES:
        result.error = f"skipped: file larger than {MAX_FILE_BYTES // (1024 * 1024)} MB"
        return result
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        result.error = str(exc)
        return result
    if b"\x00" in raw[:8192]:
        result.error = "skipped: binary file"
        return result
    content = raw.decode("utf-8", errors="replace")
    fmt = detect_format(path, content, forced_format)
    result.format = fmt
    try:
        findings, redacted = process_content(content, file=path, fmt=fmt,
                                             min_confidence=min_confidence, rule_ids=rule_ids,
                                             redact_mode=redact_mode)
    except (ValueError, csv.Error) as exc:
        result.error = f"parse error: {exc}"
        return result
    result.findings = findings
    if redact_mode and findings:
        if in_place:
            out_path = path
        elif redact_dir:
            os.makedirs(redact_dir, exist_ok=True)
            base, ext = os.path.splitext(os.path.basename(path))
            out_path = os.path.join(redact_dir, f"{base}.redacted{ext}")
        else:
            base, ext = os.path.splitext(path)
            out_path = f"{base}.redacted{ext}"
        with open(out_path, "w", encoding="utf-8", newline="") as fh:
            fh.write(redacted)
        result.error = ""  # redacted copy written; path recorded below
        for f in findings:
            f.extra.setdefault("redacted_file", out_path)
    return result


def collect_paths(inputs: list[str], recursive: bool) -> tuple[list[str], list[str]]:
    files: list[str] = []
    errors: list[str] = []
    for item in inputs:
        if os.path.isfile(item):
            files.append(item)
        elif os.path.isdir(item):
            if not recursive:
                errors.append(f"{item}: directory given without --recursive")
                continue
            for root, dirs, names in os.walk(item):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
                for name in sorted(names):
                    files.append(os.path.join(root, name))
        else:
            errors.append(f"{item}: no such file or directory")
    return files, errors
