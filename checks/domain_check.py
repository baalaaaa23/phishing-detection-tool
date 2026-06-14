"""
domain_check.py – Detects suspicious / lookalike domain patterns.

Heuristics applied
------------------
1. Brand impersonation via homoglyphs / character substitution
   e.g. paypa1.com, g00gle.com, arnazon.com
2. Hyphen-heavy domains  (e.g. secure-login-paypal-verify.com)
3. Suspicious keywords embedded in the domain or path
   e.g. "login", "verify", "update", "secure", "account", "banking"
4. Subdomain abuse – too many subdomains (> 3 levels deep)
5. Presence of '@' in the URL  (tricks browsers into ignoring the real host)
"""

import re
from urllib.parse import urlparse


# ---------------------------------------------------------------------------
# Known brand names that attackers commonly spoof
# ---------------------------------------------------------------------------
_BRANDS = [
    "paypal", "google", "facebook", "amazon", "apple", "microsoft",
    "netflix", "instagram", "twitter", "linkedin", "dropbox", "ebay",
    "wellsfargo", "chase", "bankofamerica", "citibank", "hsbc",
    "dhl", "fedex", "ups", "usps", "irs", "coinbase", "binance",
]

# Lookalike substitutions: digit/letter swaps common in typosquatting
_LEET_MAP = str.maketrans({
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "6": "g",
    "7": "t",
    "@": "a",
    "$": "s",
})

# Keywords that appear in phishing domains/paths
_SUSPICIOUS_KEYWORDS = re.compile(
    r"(login|log-?in|signin|sign-?in|verify|verif|update|secure|"
    r"account|banking|bank|wallet|password|passwd|credential|"
    r"confirm|suspended|unlock|alert|support|helpdesk|webscr|"
    r"checkout|billing|invoice|payment|pay-?now|authenticate)",
    re.IGNORECASE,
)


def _normalise(text: str) -> str:
    """Replace leet characters to surface hidden brand names."""
    return text.lower().translate(_LEET_MAP)


def check_domain(url: str) -> dict:
    """
    Return a result dict with keys 'severity' and 'message'.

    Severity:
        DANGEROUS  – strong brand impersonation detected
        SUSPICIOUS – multiple soft signals detected
        OK         – no suspicious patterns found
    """
    findings: list[str] = []
    score = 0

    try:
        parsed   = urlparse(url)
        hostname = (parsed.hostname or "").lower()
        path     = parsed.path.lower()
        full_url = url.lower()
    except Exception:
        return {"severity": "OK", "message": "Could not parse domain"}

    # 1. '@' in URL
    if "@" in full_url:
        findings.append("'@' found in URL (browser redirect trick)")
        score += 3

    # 2. Brand impersonation via leet / character substitution
    normalised_host = _normalise(hostname.replace("-", "").replace(".", ""))
    for brand in _BRANDS:
        if brand in normalised_host and brand not in hostname:
            findings.append(f"Possible brand impersonation: '{brand}'")
            score += 3
            break  # report once

    # 3. Exact brand in subdomain but not as the registered domain
    #    e.g.  paypal.login.com  →  paypal is a subdomain, not the TLD owner
    parts = hostname.split(".")
    if len(parts) >= 3:
        subdomains = ".".join(parts[:-2])
        for brand in _BRANDS:
            if brand in subdomains:
                findings.append(
                    f"Brand name '{brand}' used in subdomain (possible spoof)"
                )
                score += 2
                break

    # 4. Hyphen-heavy domain (registered domain portion)
    registered = parts[-2] if len(parts) >= 2 else hostname
    hyphen_count = registered.count("-")
    if hyphen_count >= 3:
        findings.append(f"Excessive hyphens in domain ({hyphen_count})")
        score += 2
    elif hyphen_count >= 1:
        findings.append(f"Hyphens in domain ({hyphen_count})")
        score += 1

    # 5. Suspicious keywords in hostname or path
    kw_match_host = _SUSPICIOUS_KEYWORDS.search(hostname)
    kw_match_path = _SUSPICIOUS_KEYWORDS.search(path)
    if kw_match_host:
        findings.append(
            f"Suspicious keyword in domain: '{kw_match_host.group()}'"
        )
        score += 2
    if kw_match_path:
        findings.append(
            f"Suspicious keyword in path: '{kw_match_path.group()}'"
        )
        score += 1

    # 6. Too many subdomains (> 3 meaningful levels)
    if len(parts) > 4:
        findings.append(f"Excessive subdomain depth ({len(parts) - 2} levels)")
        score += 2

    # ---------------------------------------------------------------------------
    # Verdict
    # ---------------------------------------------------------------------------
    if score == 0:
        return {
            "severity": "OK",
            "message":  "No suspicious domain patterns detected",
        }

    summary = "; ".join(findings) if findings else "Suspicious patterns found"

    if score >= 3:
        return {"severity": "DANGEROUS",  "message": summary}
    return     {"severity": "SUSPICIOUS", "message": summary}
