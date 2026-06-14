"""
shortener_check.py – Detects known URL-shortening services.

Shortened URLs hide the real destination, which is a common phishing
technique. Detecting the shortener does not mean the URL is malicious,
but it warrants caution.
"""

from urllib.parse import urlparse


# Well-known URL shortener domains
SHORTENER_DOMAINS: frozenset[str] = frozenset({
    "bit.ly",
    "tinyurl.com",
    "goo.gl",
    "ow.ly",
    "t.co",
    "buff.ly",
    "adf.ly",
    "is.gd",
    "shorte.st",
    "clck.ru",
    "cutt.ly",
    "rb.gy",
    "tiny.cc",
    "shorturl.at",
    "bl.ink",
    "rebrand.ly",
    "smarturl.it",
    "po.st",
    "soo.gd",
    "lc.chat",
    "x.co",
    "qr.ae",
    "v.gd",
    "t2m.io",
    "snip.ly",
    "ift.tt",
    "dlvr.it",
    "mcaf.ee",
    "su.pr",
})


def check_shortener(url: str) -> dict:
    """
    Return a result dict with keys 'severity' and 'message'.

    Severity:
        SUSPICIOUS – domain is a known URL shortener
        OK         – domain is not a known URL shortener
    """
    try:
        hostname = (urlparse(url).hostname or "").lower().lstrip("www.")
    except Exception:
        hostname = ""

    # Strip leading 'www.' for comparison
    bare = hostname.removeprefix("www.")

    if bare in SHORTENER_DOMAINS:
        return {
            "severity": "SUSPICIOUS",
            "message":  f"Known URL shortener detected ({bare})",
        }

    return {
        "severity": "OK",
        "message":  "No URL shortener detected",
    }
