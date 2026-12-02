"""Validator tests. All values are synthetic test data."""

import unittest

from piiseeker.masking import mask_cnic, mask_email, mask_iban, mask_mobile, mask_value
from piiseeker.validators import (
    card_brand,
    cnic_plausibility,
    iban_mod97_valid,
    luhn_valid,
    mobile_plausible,
)


class TestLuhn(unittest.TestCase):
    def test_visa_test_number_valid(self):
        self.assertTrue(luhn_valid("4242424242424242"))

    def test_invalid_check_digit(self):
        self.assertFalse(luhn_valid("4242424242424241"))

    def test_amex_test_number_valid(self):
        self.assertTrue(luhn_valid("378282246310005"))

    def test_too_short(self):
        self.assertFalse(luhn_valid("424242"))

    def test_brand_detection(self):
        self.assertEqual(card_brand("4242424242424242"), "Visa")
        self.assertEqual(card_brand("5555555555554444"), "Mastercard")
        self.assertEqual(card_brand("378282246310005"), "Amex")


class TestIbanMod97(unittest.TestCase):
    def test_synthetic_pk_iban_valid(self):
        # Synthetic IBAN constructed for testing (check digits computed).
        self.assertTrue(iban_mod97_valid("PK93MEZN0000001234567890"))

    def test_documented_example_pk_iban_valid(self):
        self.assertTrue(iban_mod97_valid("PK36SCBL0000001123456702"))

    def test_bad_check_digits_invalid(self):
        self.assertFalse(iban_mod97_valid("PK00MEZN0000001234567890"))

    def test_german_example_valid(self):
        self.assertTrue(iban_mod97_valid("DE89370400440532013000"))

    def test_spaced_iban_valid(self):
        self.assertTrue(iban_mod97_valid("PK93 MEZN 0000 0012 3456 7890"))

    def test_garbage_invalid(self):
        self.assertFalse(iban_mod97_valid("not-an-iban"))


class TestCnicPlausibility(unittest.TestCase):
    def test_punjab_cnic_plausible(self):
        delta, notes = cnic_plausibility("3520212345671")
        self.assertGreater(delta, -0.1)
        self.assertTrue(any("province" in n for n in notes))

    def test_bad_province_digit_penalised(self):
        delta, _ = cnic_plausibility("9520212345671")
        self.assertLess(delta, 0)

    def test_all_same_digit_penalised(self):
        delta, notes = cnic_plausibility("1111111111111")
        self.assertLess(delta, 0)
        self.assertTrue(any("identical" in n for n in notes))

    def test_wrong_length(self):
        delta, _ = cnic_plausibility("12345")
        self.assertEqual(delta, -1.0)


class TestMobilePlausible(unittest.TestCase):
    def test_jazz_prefix(self):
        self.assertTrue(mobile_plausible("03001234567"))

    def test_telenor_prefix(self):
        self.assertTrue(mobile_plausible("03451234567"))

    def test_unknown_prefix_rejected(self):
        self.assertFalse(mobile_plausible("03801234567"))

    def test_landline_not_mobile(self):
        self.assertFalse(mobile_plausible("04235781234"))


class TestMasking(unittest.TestCase):
    def test_mask_cnic(self):
        self.assertEqual(mask_cnic("35202-1234567-1"), "35202-*******-1")

    def test_mask_cnic_unhyphenated(self):
        self.assertEqual(mask_cnic("3520212345671"), "35202-*******-1")

    def test_mask_mobile(self):
        self.assertEqual(mask_mobile("0300-1234567"), "0300-***4567")

    def test_mask_mobile_international(self):
        self.assertEqual(mask_mobile("+92 321 9876543"), "0321-***6543")

    def test_mask_iban(self):
        self.assertEqual(mask_iban("PK93MEZN0000001234567890"), "PK93 **** **** **** 7890")

    def test_mask_email(self):
        self.assertEqual(mask_email("test.user@example.com"), "t***@example.com")

    def test_mask_card_via_mask_value(self):
        self.assertEqual(mask_value("CREDIT_CARD", "4242 4242 4242 4242"), "**** **** **** 4242")

    def test_mask_hides_middle(self):
        masked = mask_value("CNIC", "35202-1234567-1")
        self.assertNotIn("1234567", masked)


if __name__ == "__main__":
    unittest.main()
