"""Tests for checks/blacklist_check.py"""

import unittest
from checks.blacklist_check import check_blacklist


class TestBlacklistCheck(unittest.TestCase):

    def test_known_phishing_domain_is_dangerous(self):
        result = check_blacklist("http://known-phishing-site.com/login")
        self.assertEqual(result["severity"], "DANGEROUS")

    def test_paypal_spoof_is_dangerous(self):
        result = check_blacklist("https://paypa1.com/verify")
        self.assertEqual(result["severity"], "DANGEROUS")

    def test_legitimate_domain_is_ok(self):
        result = check_blacklist("https://google.com")
        self.assertEqual(result["severity"], "OK")

    def test_legitimate_https_is_ok(self):
        result = check_blacklist("https://github.com/user/repo")
        self.assertEqual(result["severity"], "OK")

    def test_subdomain_of_blacklisted_is_dangerous(self):
        # login.paypa1.com → parent paypa1.com is blacklisted
        result = check_blacklist("https://login.paypa1.com/auth")
        self.assertEqual(result["severity"], "DANGEROUS")

    def test_coinbase_phish_is_dangerous(self):
        result = check_blacklist("https://coinbase-support-verify.com")
        self.assertEqual(result["severity"], "DANGEROUS")


if __name__ == "__main__":
    unittest.main()
