"""
https_check.py – Checks whether the URL uses HTTPS or plain HTTP.

HTTPS does not guarantee safety, but the absence of it on a login-type
page is a strong phishing signal.
"""

from urllib.parse import urlparse


def check_https(url: str) -> dict:
    """
    Return a result dict with keys 'severity' and 'message'.

    Severity:
        OK         – scheme is 'https'
        SUSPICIOUS – scheme is 'http' (unencrypted)
    """
    try:
        scheme = urlparse(url).scheme.lower()
    except Exception:
        scheme = ""

    if scheme == "https":
        return {
            "severity": "OK",
            "message":  "HTTPS is used (encrypted connection)",
        }

    return {
        "severity": "SUSPICIOUS",
        "message":  "HTTP used – connection is NOT encrypted",
    }
