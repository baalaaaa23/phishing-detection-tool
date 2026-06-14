"""Tests for checks/length_check.py"""

import unittest
from checks.length_check import check_url_length, SAFE_LENGTH, WARNING_LENGTH


class TestLengthCheck(unittest.TestCase):

    def test_short_url_is_ok(self):
        url = "https://google.com"
        result = check_url_length(url)
        self.assertEqual(result["severity"], "OK")

    def test_exactly_safe_length_is_ok(self):
        url = "https://example.com/" + "a" * (SAFE_LENGTH - len("https://example.com/"))
        self.assertEqual(len(url), SAFE_LENGTH)
        result = check_url_length(url)
        self.assertEqual(result["severity"], "OK")

    def test_slightly_over_safe_is_suspicious(self):
        url = "https://example.com/" + "a" * (SAFE_LENGTH - len("https://example.com/") + 1)
        self.assertGreater(len(url), SAFE_LENGTH)
        result = check_url_length(url)
        self.assertEqual(result["severity"], "SUSPICIOUS")

    def test_very_long_url_is_dangerous(self):
        url = "https://example.com/" + "a" * (WARNING_LENGTH + 10)
        self.assertGreater(len(url), WARNING_LENGTH)
        result = check_url_length(url)
        self.assertEqual(result["severity"], "DANGEROUS")

    def test_message_contains_length(self):
        url = "https://example.com"
        result = check_url_length(url)
        self.assertIn(str(len(url)), result["message"])


if __name__ == "__main__":
    unittest.main()
