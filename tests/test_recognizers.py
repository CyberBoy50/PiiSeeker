"""Recognizer tests. Every PII value below is synthetic test data."""

import unittest

from piiseeker.recognizers import RULES, RULES_BY_ID, scan_unit


def scan(text, **kw):
    return scan_unit(text, context=text, file="test.txt", line=1, **kw)


def rule_ids(text, **kw):
    return [f.rule_id for f in scan(text, **kw)]


class TestRuleCatalogue(unittest.TestCase):
    def test_rule_count_in_range(self):
        self.assertTrue(15 <= len(RULES) <= 24)

    def test_rule_ids_numbered_and_unique(self):
        ids = [r.rule_id for r in RULES]
        self.assertEqual(len(ids), len(set(ids)))
        for rid in ids:
            self.assertRegex(rid, r"^PI-\d{3}$")

    def test_every_rule_has_urdu_name_and_description(self):
        for rule in RULES:
            self.assertTrue(rule.urdu_name)
            self.assertTrue(rule.description)


class TestCnic(unittest.TestCase):
    def test_hyphenated_cnic_detected(self):
        findings = scan("CNIC: 35202-1234567-1")
        self.assertEqual([f.rule_id for f in findings], ["PI-001"])
        self.assertEqual(findings[0].masked_text, "35202-*******-1")
        self.assertGreaterEqual(findings[0].confidence, 0.9)

    def test_hyphenated_cnic_column(self):
        findings = scan("id=35202-1234567-1")
        self.assertEqual(findings[0].column, 4)

    def test_unhyphenated_with_context_high_confidence(self):
        findings = scan("CNIC 3520212345671")
        self.assertEqual(findings[0].rule_id, "PI-002")
        self.assertGreaterEqual(findings[0].confidence, 0.85)

    def test_unhyphenated_bare_low_confidence(self):
        findings = scan("ref 3520212345671 end")
        self.assertEqual(findings[0].rule_id, "PI-002")
        self.assertLess(findings[0].confidence, 0.75)

    def test_unhyphenated_all_same_rejected(self):
        self.assertNotIn("PI-002", rule_ids("num 1111111111111"))

    def test_timestamp_not_flagged_as_cnic(self):
        self.assertNotIn("PI-002", rule_ids("timestamp 1712345678901"))

    def test_bad_province_lower_confidence(self):
        good = scan("35202-1234567-1")[0].confidence
        bad = scan("95202-1234567-1")[0].confidence
        self.assertLess(bad, good)

    def test_short_number_not_cnic(self):
        self.assertEqual(scan("code 35202-123456-1"), [])

    def test_space_separated_cnic(self):
        self.assertEqual(rule_ids("CNIC 35202 1234567 1"), ["PI-001"])

    def test_urdu_digit_cnic(self):
        findings = scan("قومی شناختی کارڈ ۳۵۲۰۲-۱۲۳۴۵۶۷-۱")
        self.assertEqual([f.rule_id for f in findings], ["PI-001"])
        self.assertEqual(findings[0].masked_text, "35202-*******-1")


class TestPkMobile(unittest.TestCase):
    def test_national_hyphenated(self):
        self.assertEqual(rule_ids("call 0300-1234567"), ["PI-003"])

    def test_national_plain(self):
        self.assertEqual(rule_ids("call 03451234567"), ["PI-003"])

    def test_international_plus92(self):
        self.assertEqual(rule_ids("call +92 321 9876543"), ["PI-004"])

    def test_international_0092(self):
        self.assertEqual(rule_ids("call 00923331234567"), ["PI-004"])

    def test_unknown_prefix_rejected(self):
        self.assertNotIn("PI-003", rule_ids("call 0380-1234567"))

    def test_mobile_masked(self):
        findings = scan("0300-1234567")
        self.assertEqual(findings[0].masked_text, "0300-***4567")

    def test_mobile_space_grouped(self):
        self.assertEqual(rule_ids("call 0300 123 4567"), ["PI-003"])

    def test_urdu_digit_mobile(self):
        self.assertEqual(rule_ids("موبائل ۰۳۰۰-۱۲۳۴۵۶۷"), ["PI-003"])


class TestLandline(unittest.TestCase):
    def test_lahore_landline(self):
        self.assertEqual(rule_ids("PTCL 042-35781234"), ["PI-005"])

    def test_unknown_area_rejected(self):
        self.assertNotIn("PI-005", rule_ids("num 030-1234567"))


class TestIban(unittest.TestCase):
    def test_pk_iban_valid(self):
        findings = scan("IBAN PK93MEZN0000001234567890")
        self.assertEqual([f.rule_id for f in findings], ["PI-006"])
        self.assertIn("mod-97 checksum VALID", findings[0].evidence)

    def test_pk_iban_spaced(self):
        self.assertEqual(rule_ids("PK93 MEZN 0000 0012 3456 7890"), ["PI-006"])

    def test_pk_iban_bad_checksum_flagged_low(self):
        findings = scan("PK00MEZN0000001234567890")
        self.assertEqual([f.rule_id for f in findings], ["PI-007"])
        self.assertLess(findings[0].confidence, 0.7)

    def test_generic_iban_valid(self):
        self.assertEqual(rule_ids("DE89370400440532013000"), ["PI-008"])

    def test_generic_iban_bad_checksum_not_flagged(self):
        self.assertNotIn("PI-008", rule_ids("DE00370400440532013000"))

    def test_pk_iban_lowercase(self):
        self.assertEqual(rule_ids("pk93mezn0000001234567890"), ["PI-006"])


class TestEmailAndCard(unittest.TestCase):
    def test_email_detected_and_masked(self):
        findings = scan("mail test.user@example.com now")
        self.assertEqual(findings[0].rule_id, "PI-009")
        self.assertEqual(findings[0].masked_text, "t***@example.com")

    def test_card_luhn_valid(self):
        findings = scan("4242 4242 4242 4242")
        self.assertEqual([f.rule_id for f in findings], ["PI-010"])
        self.assertEqual(findings[0].masked_text, "**** **** **** 4242")

    def test_card_luhn_invalid_with_context(self):
        self.assertEqual(rule_ids("visa card 4242 4242 4242 4241"), ["PI-011"])

    def test_card_luhn_invalid_without_context_ignored(self):
        self.assertNotIn("PI-011", rule_ids("num 4242 4242 4242 4241"))

    def test_bare_13_digit_is_cnic_not_card(self):
        self.assertEqual(rule_ids("CNIC 3520212345671"), ["PI-002"])


class TestNetworkAndSecrets(unittest.TestCase):
    def test_ipv4_valid(self):
        self.assertEqual(rule_ids("host 192.168.1.10"), ["PI-012"])

    def test_ipv4_bad_octet_rejected(self):
        self.assertNotIn("PI-012", rule_ids("host 999.10.1.1"))

    def test_version_string_not_ipv4_by_default(self):
        self.assertNotIn("PI-012", rule_ids("version 1.2.3.4 released"))

    def test_ipv6_valid(self):
        findings = scan("addr 2001:db8::1")
        self.assertEqual([f.rule_id for f in findings], ["PI-013"])
        self.assertEqual(findings[0].matched_text, "2001:db8::1")

    def test_time_not_ipv6(self):
        self.assertNotIn("PI-013", rule_ids("at 12:30:45 sharp"))

    def test_url_credentials(self):
        findings = scan("https://admin:SecretPass1@db.example.com/login")
        self.assertEqual([f.rule_id for f in findings], ["PI-014"])
        self.assertNotIn("SecretPass1", findings[0].masked_text)

    def test_aws_key(self):
        self.assertEqual(rule_ids("key AKIAIOSFODNN7EXAMPLE"), ["PI-015"])

    def test_jwt(self):
        token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123"
        findings = scan(f"auth {token}")
        self.assertEqual([f.rule_id for f in findings], ["PI-016"])
        self.assertGreaterEqual(findings[0].confidence, 0.9)

    def test_private_key_header(self):
        self.assertEqual(rule_ids("-----BEGIN RSA PRIVATE KEY-----"), ["PI-017"])

    def test_secret_assignment_span_is_value_only(self):
        findings = scan("password=SuperSecret123")
        self.assertEqual([f.rule_id for f in findings], ["PI-018"])
        self.assertEqual(findings[0].matched_text, "SuperSecret123")

    def test_secret_placeholder_ignored(self):
        self.assertNotIn("PI-018", rule_ids("password=changeme"))

    def test_prefixed_token(self):
        self.assertEqual(rule_ids("ghp_1234567890abcdefghij1234567890abcd"), ["PI-022"])

    def test_jwt_wins_overlap_over_secret_assignment(self):
        token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123"
        self.assertEqual(rule_ids(f"token={token}"), ["PI-016"])


class TestContextualPk(unittest.TestCase):
    def test_passport_with_context(self):
        self.assertEqual(rule_ids("Passport No: AB1234567"), ["PI-019"])

    def test_passport_without_context_ignored(self):
        self.assertNotIn("PI-019", rule_ids("code AB1234567"))

    def test_ntn_with_context(self):
        self.assertEqual(rule_ids("NTN: 1234567-8"), ["PI-020"])

    def test_ntn_without_context_ignored(self):
        self.assertNotIn("PI-020", rule_ids("ref 1234567-8"))

    def test_dob_with_context(self):
        self.assertEqual(rule_ids("Date of birth: 15/06/1995"), ["PI-021"])

    def test_dob_iso_with_context(self):
        self.assertEqual(rule_ids("DOB 1995-06-15"), ["PI-021"])

    def test_date_without_context_ignored(self):
        self.assertNotIn("PI-021", rule_ids("meeting 15/06/1995"))


class TestScanUnitBehaviour(unittest.TestCase):
    def test_min_confidence_filter(self):
        self.assertEqual(scan("ref 3520212345671", min_confidence=0.9), [])

    def test_rule_selection(self):
        findings = scan("CNIC 35202-1234567-1 mail a@example.com", rule_ids={"PI-009"})
        self.assertEqual([f.rule_id for f in findings], ["PI-009"])

    def test_multiple_findings_one_line_sorted(self):
        findings = scan("a@example.com then 35202-1234567-1")
        self.assertEqual([f.rule_id for f in findings], ["PI-009", "PI-001"])

    def test_clean_text_no_findings(self):
        self.assertEqual(scan("The quick brown fox jumps over the lazy dog."), [])

    def test_evidence_present_on_every_finding(self):
        findings = scan("CNIC 35202-1234567-1, 0300-1234567, a@example.com")
        self.assertEqual(len(findings), 3)
        for f in findings:
            self.assertTrue(f.evidence)
            self.assertTrue(f.masked_text)
            self.assertGreater(f.column, 0)

    def test_rules_by_id_lookup(self):
        self.assertEqual(RULES_BY_ID["PI-006"].entity_type, "IBAN_PK")


if __name__ == "__main__":
    unittest.main()
