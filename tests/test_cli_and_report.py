"""CLI and report tests. All PII values are synthetic."""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from piiseeker.cli import main
from piiseeker.report import render_json_report, render_rules, render_text_report, summarise
from piiseeker.scanner import scan_file


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class CliTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write(self, name, content):
        path = os.path.join(self.tmp.name, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        return path


class TestCli(CliTestBase):
    def test_scan_findings_exit_1_on_high(self):
        path = self.write("a.txt", "CNIC 35202-1234567-1\n")
        code, out, _ = run_cli(["scan", path])
        self.assertEqual(code, 1)
        self.assertIn("PI-001", out)

    def test_scan_clean_exit_0(self):
        path = self.write("a.txt", "hello world\n")
        code, out, _ = run_cli(["scan", path])
        self.assertEqual(code, 0)
        self.assertIn("No sensitive information found", out)

    def test_fail_on_never(self):
        path = self.write("a.txt", "CNIC 35202-1234567-1\n")
        code, _, _ = run_cli(["scan", path, "--fail-on", "never"])
        self.assertEqual(code, 0)

    def test_fail_on_critical_ignores_high(self):
        path = self.write("a.txt", "CNIC 35202-1234567-1\n")
        code, _, _ = run_cli(["scan", path, "--fail-on", "critical"])
        self.assertEqual(code, 0)

    def test_missing_file_exit_2(self):
        code, _, err = run_cli(["scan", os.path.join(self.tmp.name, "nope.txt")])
        self.assertEqual(code, 2)
        self.assertIn("error", err)

    def test_json_format_parseable_and_masked(self):
        path = self.write("a.txt", "CNIC 35202-1234567-1\n")
        code, out, _ = run_cli(["scan", path, "--format", "json"])
        data = json.loads(out)
        self.assertEqual(data["summary"]["total_findings"], 1)
        finding = data["files"][0]["findings"][0]
        self.assertEqual(finding["matched_text"], "35202-*******-1")

    def test_include_raw_flag(self):
        path = self.write("a.txt", "CNIC 35202-1234567-1\n")
        _, out, _ = run_cli(["scan", path, "--format", "json", "--include-raw"])
        data = json.loads(out)
        self.assertEqual(data["files"][0]["findings"][0]["matched_text"], "35202-1234567-1")

    def test_output_file(self):
        path = self.write("a.txt", "a@example.com\n")
        report_path = os.path.join(self.tmp.name, "report.txt")
        code, out, _ = run_cli(["scan", path, "--output", report_path])
        self.assertTrue(os.path.exists(report_path))
        self.assertIn("Report written", out)

    def test_rules_subcommand(self):
        code, out, _ = run_cli(["rules"])
        self.assertEqual(code, 0)
        self.assertIn("PI-001", out)
        self.assertIn("PI-022", out)

    def test_rules_filter(self):
        path = self.write("a.txt", "CNIC 35202-1234567-1 mail a@example.com\n")
        _, out, _ = run_cli(["scan", path, "--rules", "PI-009", "--format", "json"])
        data = json.loads(out)
        self.assertEqual(data["summary"]["total_findings"], 1)
        self.assertEqual(data["summary"]["by_rule"], {"PI-009": 1})

    def test_exclude_rules(self):
        path = self.write("a.txt", "CNIC 35202-1234567-1 mail a@example.com\n")
        _, out, _ = run_cli(["scan", path, "--exclude-rules", "PI-009", "--format", "json"])
        data = json.loads(out)
        self.assertEqual(data["summary"]["by_rule"], {"PI-001": 1})

    def test_unknown_rule_rejected(self):
        path = self.write("a.txt", "hello\n")
        with self.assertRaises(SystemExit):
            run_cli(["scan", path, "--rules", "PI-999"])

    def test_min_confidence_cli(self):
        path = self.write("a.txt", "ref 3520212345671\n")
        _, out, _ = run_cli(["scan", path, "--min-confidence", "0.9", "--format", "json"])
        self.assertEqual(json.loads(out)["summary"]["total_findings"], 0)

    def test_recursive_cli(self):
        self.write("a.txt", "a@example.com\n")
        code, out, _ = run_cli(["scan", self.tmp.name, "--recursive", "--format", "json"])
        self.assertEqual(json.loads(out)["summary"]["total_findings"], 1)

    def test_redact_via_cli(self):
        path = self.write("a.txt", "CNIC 35202-1234567-1\n")
        run_cli(["scan", path, "--redact-mode", "mask"])
        self.assertTrue(os.path.exists(os.path.join(self.tmp.name, "a.redacted.txt")))
        with open(path, encoding="utf-8") as fh:
            self.assertIn("35202-1234567-1", fh.read())

    def test_no_command_shows_help(self):
        code, out, _ = run_cli([])
        self.assertEqual(code, 2)
        self.assertIn("PiiSeeker", out)


class TestReports(CliTestBase):
    def scan_one(self, content, name="a.txt"):
        return [scan_file(self.write(name, content))]

    def test_text_report_is_bilingual(self):
        report = render_text_report(self.scan_one("CNIC 35202-1234567-1\n"))
        self.assertIn("خلاصہ", report)
        self.assertIn("Summary", report)
        self.assertIn("قومی شناختی کارڈ", report)

    def test_text_report_masks_raw_values(self):
        report = render_text_report(self.scan_one("CNIC 35202-1234567-1\n"))
        self.assertNotIn("1234567", report)
        self.assertIn("35202-*******-1", report)

    def test_text_report_has_location_and_evidence(self):
        report = render_text_report(self.scan_one("x\nCNIC 35202-1234567-1\n"))
        self.assertIn(":2:", report)
        self.assertIn("Evidence", report)

    def test_summary_counts(self):
        results = self.scan_one("35202-1234567-1\n0300-1234567\na@example.com\n")
        summary = summarise(results)
        self.assertEqual(summary["total_findings"], 3)
        self.assertEqual(summary["by_type"]["CNIC"], 1)
        self.assertEqual(summary["max_severity"], "high")

    def test_json_report_structure(self):
        report = json.loads(render_json_report(self.scan_one("a@example.com\n")))
        self.assertEqual(report["tool"], "PiiSeeker")
        self.assertIn("summary", report)
        self.assertIn("files", report)

    def test_rules_listing_complete(self):
        listing = render_rules()
        for i in range(1, 23):
            self.assertIn(f"PI-{i:03d}", listing)


if __name__ == "__main__":
    unittest.main()
