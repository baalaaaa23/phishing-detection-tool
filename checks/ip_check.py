"""
ip_check.py – Detects URLs that use a raw IP address instead of a domain name.

Raw-IP URLs are a strong phishing indicator because legitimate services
almost never expose their IP directly.
"""

import re
from urllib.parse import urlparse


# Matches IPv4 addresses (e.g. 192.168.1.1)
_IPV4_RE = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$"
)

# Matches IPv6 addresses inside brackets (e.g. [::1])
_IPV6_RE = re.compile(r"^\[.*\]$")


def check_ip_url(url: str) -> dict:
    """
    Return a result dict with keys 'severity' and 'message'.

    Severity:
        DANGEROUS  – hostname is a raw IPv4 or IPv6 address
        OK         – hostname is a normal domain name
    """
    try:
        hostname = urlparse(url).hostname or ""
    except Exception:
        hostname = ""

    if _IPV4_RE.match(hostname) or _IPV6_RE.match(hostname):
        return {
            "severity": "DANGEROUS",
            "message":  f"Raw IP address used as host ({hostname})",
        }

    return {
        "severity": "OK",
        "message":  "Domain name used (not a raw IP)",
    }
