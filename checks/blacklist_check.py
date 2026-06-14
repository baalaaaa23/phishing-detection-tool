"""
blacklist_check.py – Compares the URL's domain against a local blacklist file.

The blacklist is stored in  data/blacklist.txt  (one domain per line).
Lines starting with '#' are treated as comments and ignored.
"""

import os
from urllib.parse import urlparse
from functools import lru_cache


# Path is resolved relative to this file's location so the tool works
# regardless of the current working directory.
_HERE       = os.path.dirname(os.path.abspath(__file__))
_BLACKLIST  = os.path.join(_HERE, "..", "data", "blacklist.txt")


@lru_cache(maxsize=1)
def _load_blacklist(path: str) -> frozenset:
    """Load and cache the blacklist from *path*."""
    domains: set[str] = set()

    if not os.path.isfile(path):
        return frozenset()

    with open(path, "r", encoding="utf-8") as fh:
        for raw_line in fh:
            line = raw_line.strip().lower()
            if not line or line.startswith("#"):
                continue
            domains.add(line)

    return frozenset(domains)


def check_blacklist(url: str) -> dict:
    """
    Return a result dict with keys 'severity' and 'message'.

    Severity:
        DANGEROUS  – domain (or any parent domain) found in blacklist
        OK         – domain not found in blacklist
    """
    try:
        hostname = (urlparse(url).hostname or "").lower().lstrip("www.")
    except Exception:
        hostname = ""

    blacklist = _load_blacklist(_BLACKLIST)

    # Check the full hostname and every parent domain level
    # e.g. "login.paypa1-secure.com" → also checks "paypa1-secure.com"
    parts = hostname.split(".")
    domains_to_check = {
        ".".join(parts[i:]) for i in range(len(parts) - 1)
    }
    domains_to_check.add(hostname)

    matched = domains_to_check & blacklist
    if matched:
        hit = sorted(matched)[0]
        return {
            "severity": "DANGEROUS",
            "message":  f"Domain matched blacklist entry: {hit}",
        }

    return {
        "severity": "OK",
        "message":  "Domain not found in local blacklist",
    }
