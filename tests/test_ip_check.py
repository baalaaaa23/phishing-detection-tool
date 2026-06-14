"""Tests for checks/ip_check.py"""

import unittest
from checks.ip_check import check_ip_url


class TestIpCheck(unittest.TestCase):

    def test_ipv4_url_is_dangerous(self):
        result = check_ip_url("http://192.168.1.1/login")
        self.assertEqual(result["severity"], "DANGEROUS")

    def test_loopback_is_dangerous(self):
        result = check_ip_url("http://127.0.0.1/admin")
        self.assertEqual(result["severity"], "DANGEROUS")

    def test_public_ip_is_dangerous(self):
        result = check_ip_url("https://203.0.113.45/phish")
        self.assertEqual(result["severity"], "DANGEROUS")

    def test_normal_domain_is_ok(self):
        result = check_ip_url("https://google.com")
        self.assertEqual(result["severity"], "OK")

    def test_subdomain_is_ok(self):
        result = check_ip_url("https://mail.google.com/inbox")
        self.assertEqual(result["severity"], "OK")

    def test_ipv6_url_is_dangerous(self):
        result = check_ip_url("http://[::1]/login")
        self.assertEqual(result["severity"], "DANGEROUS")


if __name__ == "__main__":
    unittest.main()
