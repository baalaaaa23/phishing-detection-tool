"""
length_check.py – Flags URLs that are abnormally long.

Phishing URLs tend to be long because they embed the target brand name,
extra subdomains, or obfuscation tokens in the path/query string.

Thresholds (configurable via constants):
    <= SAFE_LENGTH      → OK
    <= WARNING_LENGTH   → SUSPICIOUS
    > WARNING_LENGTH    → DANGEROUS
"""

SAFE_LENGTH    = 75
WARNING_LENGTH = 100


def check_url_length(url: str) -> dict:
    """
    Return a result dict with keys 'severity' and 'message'.
    """
    length = len(url)

    if length <= SAFE_LENGTH:
        return {
            "severity": "OK",
            "message":  f"URL length is {length} chars (≤ {SAFE_LENGTH})",
        }

    if length <= WARNING_LENGTH:
        return {
            "severity": "SUSPICIOUS",
            "message":  f"URL length is {length} chars (> {SAFE_LENGTH})",
        }

    return {
        "severity": "DANGEROUS",
        "message":  f"URL length is {length} chars (> {WARNING_LENGTH})",
    }
