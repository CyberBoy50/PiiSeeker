"""Scanner / redaction tests. All PII values are synthetic."""

import json
import os
import tempfile
import unittest

from piiseeker.scanner import collect_paths, detect_format, scan_file


class ScannerTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write(self, name, content, mode="w"):
        path = os.path.join(self.tmp.name, name)
        with open(path, mode, encoding=None if "b" in mode else "utf-8") as fh:
            fh.write(content)
        return path


class TestTextScanning(ScannerTestBase):
    def test_text_file_line_numbers(self):
        path = self.write("a.txt", "hello\nCNIC: 35202-1234567-1\nbye\n")
        result = scan_file(path)
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].line, 2)
        self.assertEqual(result.format, "text")

    def test_clean_file(self):
        path = self.write("clean.txt", "nothing sensitive here\n")
        result = scan_file(path)
        self.assertEqual(result.findings, [])
        self.assertEqual(result.error, "")

    def test_missing_file_error(self):
        result = scan_file(os.path.join(self.tmp.name, "nope.txt"))
        self.assertTrue(result.error)

    def test_binary_file_skipped(self):
        path = self.write("bin.dat", b"\x00\x01\x02binary", mode="wb")
        result = scan_file(path)
        self.assertIn("binary", result.error)


class TestCsvScanning(ScannerTestBase):
    def test_csv_field_names_and_locations(self):
        path = self.write("data.csv", "name,cnic,mobile\nTest User,35202-1234567-1,0300-1234567\n")
        result = scan_file(path)
        self.assertEqual(result.format, "csv")
        self.assertEqual(len(result.findings), 2)
        cnic = next(f for f in result.findings if f.rule_id == "PI-001")
        self.assertEqual(cnic.extra["csv_field"], "cnic")
        self.assertEqual(cnic.line, 2)
        self.assertEqual(cnic.column, 2)

    def test_csv_header_context_boosts_passport(self):
        path = self.write("p.csv", "name,passport\nTest,AB1234567\n")
        result = scan_file(path)
        self.assertEqual([f.rule_id for f in result.findings], ["PI-019"])


class TestJsonScanning(ScannerTestBase):
    def test_json_recursive_paths(self):
        payload = {"user": {"cnic": "35202-1234567-1", "contacts": ["0300-1234567"]}}
        path = self.write("data.json", json.dumps(payload))
        result = scan_file(path)
        self.assertEqual(result.format, "json")
        paths = {f.extra["json_path"] for f in result.findings}
        self.assertIn("$.user.cnic", paths)
        self.assertIn("$.user.contacts[0]", paths)

    def test_json_key_context_boosts_cnic(self):
        path = self.write("k.json", json.dumps({"cnic": "3520212345671"}))
        result = scan_file(path)
        self.assertEqual(result.findings[0].rule_id, "PI-002")
        self.assertGreaterEqual(result.findings[0].confidence, 0.85)

    def test_json_numeric_cnic_scanned(self):
        path = self.write("n.json", json.dumps({"cnic": 3520212345671}))
        result = scan_file(path)
        self.assertEqual([f.rule_id for f in result.findings], ["PI-002"])
        self.assertTrue(result.findings[0].extra["json_numeric"])

    def test_json_in_txt_sniffed(self):
        path = self.write("sneaky.txt", '{"email": "a@example.com"}')
        result = scan_file(path)
        self.assertEqual(result.format, "json")
        self.assertEqual(len(result.findings), 1)

    def test_invalid_json_error(self):
        path = self.write("bad.json", "{not json")
        result = scan_file(path)
        self.assertIn("parse error", result.error)


class TestRedaction(ScannerTestBase):
    def test_mask_redaction_writes_copy_original_untouched(self):
        original = "CNIC: 35202-1234567-1\n"
        path = self.write("a.txt", original)
        result = scan_file(path, redact_mode="mask")
        with open(path, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), original)
        redacted_path = result.findings[0].extra["redacted_file"]
        with open(redacted_path, encoding="utf-8") as fh:
            self.assertIn("35202-*******-1", fh.read())

    def test_token_redaction(self):
        path = self.write("a.txt", "mail a@example.com\n")
        result = scan_file(path, redact_mode="token")
        with open(result.findings[0].extra["redacted_file"], encoding="utf-8") as fh:
            self.assertIn("[REDACTED:EMAIL]", fh.read())

    def test_redact_dir(self):
        path = self.write("a.txt", "0300-1234567\n")
        out_dir = os.path.join(self.tmp.name, "out")
        result = scan_file(path, redact_mode="mask", redact_dir=out_dir)
        self.assertTrue(os.path.exists(os.path.join(out_dir, "a.redacted.txt")))
        self.assertEqual(result.findings[0].extra["redacted_file"], os.path.join(out_dir, "a.redacted.txt"))

    def test_in_place_overwrites(self):
        path = self.write("a.txt", "CNIC 35202-1234567-1\n")
        scan_file(path, redact_mode="mask", in_place=True)
        with open(path, encoding="utf-8") as fh:
            content = fh.read()
        self.assertIn("35202-*******-1", content)
        self.assertNotIn("1234567", content)

    def test_no_redacted_file_when_clean(self):
        path = self.write("clean.txt", "hello world\n")
        scan_file(path, redact_mode="mask")
        self.assertFalse(os.path.exists(os.path.join(self.tmp.name, "clean.redacted.txt")))

    def test_json_redaction_stays_valid_json(self):
        path = self.write("d.json", json.dumps({"cnic": "35202-1234567-1"}))
        result = scan_file(path, redact_mode="token")
        with open(result.findings[0].extra["redacted_file"], encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertEqual(data["cnic"], "[REDACTED:CNIC]")

    def test_csv_redaction_masks_cells(self):
        path = self.write("d.csv", "name,cnic\nTest,35202-1234567-1\n")
        result = scan_file(path, redact_mode="mask")
        with open(result.findings[0].extra["redacted_file"], encoding="utf-8") as fh:
            self.assertIn("35202-*******-1", fh.read())

    def test_secret_assignment_redacts_value_only(self):
        path = self.write("cfg.txt", "password=SuperSecret123\n")
        result = scan_file(path, redact_mode="token")
        with open(result.findings[0].extra["redacted_file"], encoding="utf-8") as fh:
            self.assertIn("password=[REDACTED:SECRET]", fh.read())


class TestCollectPaths(ScannerTestBase):
    def test_recursive_collect(self):
        sub = os.path.join(self.tmp.name, "sub")
        os.makedirs(sub)
        self.write("a.txt", "x")
        with open(os.path.join(sub, "b.txt"), "w", encoding="utf-8") as fh:
            fh.write("y")
        files, errors = collect_paths([self.tmp.name], recursive=True)
        self.assertEqual(len(files), 2)
        self.assertEqual(errors, [])

    def test_directory_without_recursive_errors(self):
        files, errors = collect_paths([self.tmp.name], recursive=False)
        self.assertEqual(files, [])
        self.assertTrue(errors)

    def test_missing_path_errors(self):
        files, errors = collect_paths(["/nonexistent-xyz"], recursive=False)
        self.assertTrue(errors)

    def test_detect_format(self):
        self.assertEqual(detect_format("x.csv", ""), "csv")
        self.assertEqual(detect_format("x.json", ""), "json")
        self.assertEqual(detect_format("x.txt", "hello"), "text")
        self.assertEqual(detect_format("x.txt", '{"a": 1}'), "json")
        self.assertEqual(detect_format("x.csv", "", forced="text"), "text")


if __name__ == "__main__":
    unittest.main()
