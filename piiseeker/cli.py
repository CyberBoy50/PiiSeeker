"""Command-line interface for PiiSeeker."""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .models import SEVERITY_ORDER
from .recognizers import RULES_BY_ID
from .report import render_json_report, render_rules, render_text_report, summarise
from .scanner import collect_paths, scan_file


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="piiseeker",
        description="PiiSeeker — Pakistan-aware PII scanner (CNIC, PK mobile/IBAN, cards, emails, secrets).",
    )
    parser.add_argument("--version", action="version", version=f"PiiSeeker {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="Scan files for PII")
    scan.add_argument("paths", nargs="+", help="Files (or directories with --recursive) to scan")
    scan.add_argument("-r", "--recursive", action="store_true", help="Recurse into directories")
    scan.add_argument("--format", choices=["text", "json"], default="text", help="Report format (default: text, bilingual Urdu/English)")
    scan.add_argument("--output", metavar="FILE", help="Write the report to FILE instead of stdout")
    scan.add_argument("--min-confidence", type=float, default=0.50, metavar="0.0-1.0",
                      help="Only report findings at or above this confidence (default: 0.50)")
    scan.add_argument("--rules", metavar="PI-001,PI-006", help="Only run these comma-separated rules")
    scan.add_argument("--exclude-rules", metavar="PI-012", help="Exclude these comma-separated rules")
    scan.add_argument("--input-format", choices=["auto", "text", "csv", "json"], default="auto",
                      help="Force input format instead of auto-detecting (default: auto)")
    scan.add_argument("--redact-mode", choices=["none", "mask", "token"], default="none",
                      help="Write redacted copies: mask (35202-*******-1) or token ([REDACTED:CNIC]). Originals are never modified unless --in-place is given.")
    scan.add_argument("--redact-dir", metavar="DIR", help="Directory for redacted copies (default: alongside each file as <name>.redacted<ext>)")
    scan.add_argument("--in-place", action="store_true",
                      help="DANGER: overwrite original files with redacted content. Only use on copies you own.")
    scan.add_argument("--include-raw", action="store_true",
                      help="Include raw matched values in JSON reports (default: masked). Use with care.")
    scan.add_argument("--fail-on", choices=["low", "medium", "high", "critical", "never"], default="high",
                      help="Exit 1 when a finding at or above this severity exists (default: high)")

    sub.add_parser("rules", help="List all numbered rules (PI-001 .. PI-022)")
    return parser


def _parse_rule_ids(args) -> set[str] | None:
    selected = None
    if args.rules:
        selected = {r.strip().upper() for r in args.rules.split(",") if r.strip()}
        unknown = selected - set(RULES_BY_ID)
        if unknown:
            raise SystemExit(f"Unknown rule id(s): {', '.join(sorted(unknown))}")
    if args.exclude_rules:
        excluded = {r.strip().upper() for r in args.exclude_rules.split(",") if r.strip()}
        unknown = excluded - set(RULES_BY_ID)
        if unknown:
            raise SystemExit(f"Unknown rule id(s): {', '.join(sorted(unknown))}")
        base = selected if selected is not None else set(RULES_BY_ID)
        selected = base - excluded
    return selected


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "rules":
        sys.stdout.write(render_rules())
        return 0
    if args.command != "scan":
        parser.print_help()
        return 2
    if not (0.0 <= args.min_confidence <= 1.0):
        parser.error("--min-confidence must be between 0.0 and 1.0")
    rule_ids = _parse_rule_ids(args)
    files, errors = collect_paths(args.paths, args.recursive)
    for err in errors:
        print(f"error: {err}", file=sys.stderr)
    if not files:
        return 2
    redact_mode = None if args.redact_mode == "none" else args.redact_mode
    results = [
        scan_file(path, min_confidence=args.min_confidence, rule_ids=rule_ids,
                  forced_format=args.input_format, redact_mode=redact_mode,
                  redact_dir=args.redact_dir, in_place=args.in_place)
        for path in files
    ]
    report = (render_json_report(results, include_raw=args.include_raw)
              if args.format == "json" else render_text_report(results))
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report)
        summary = summarise(results)
        print(f"Report written to {args.output} — {summary['total_findings']} finding(s) in {summary['files_scanned']} file(s).")
    else:
        sys.stdout.write(report)
    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    worst = max((f.severity_rank for r in results for f in r.findings), default=0)
    return 1 if worst >= threshold else 0


if __name__ == "__main__":
    raise SystemExit(main())
