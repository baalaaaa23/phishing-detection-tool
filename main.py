"""
main.py – Entry point for the Phishing Detection System.

Usage:
    python main.py --url <URL>

Examples:
    python main.py --url https://google.com
    python main.py --url http://192.168.1.1/login
    python main.py --url https://bit.ly/abc123
"""

import argparse
import sys
from urllib.parse import urlparse

try:
    from colorama import Fore, Style, init as colorama_init
    colorama_init(autoreset=True)
    HAS_COLOR = True
except ImportError:
    HAS_COLOR = False

from checks.ip_check import check_ip_url
from checks.length_check import check_url_length
from checks.https_check import check_https
from checks.shortener_check import check_shortener
from checks.blacklist_check import check_blacklist
from checks.domain_check import check_domain


# ---------------------------------------------------------------------------
# Colour helpers
# ---------------------------------------------------------------------------

def _color(text: str, severity: str) -> str:
    """Wrap text in a terminal colour based on severity."""
    if not HAS_COLOR:
        return text
    mapping = {
        "DANGEROUS":  Fore.RED + Style.BRIGHT,
        "SUSPICIOUS": Fore.YELLOW + Style.BRIGHT,
        "OK":         Fore.GREEN,
    }
    code = mapping.get(severity.upper(), "")
    return f"{code}{text}{Style.RESET_ALL}"


def _icon(severity: str) -> str:
    mapping = {
        "DANGEROUS":  "[!]",
        "SUSPICIOUS": "[!]",
        "OK":         "[✓]",
    }
    return mapping.get(severity.upper(), "[?]")


# ---------------------------------------------------------------------------
# URL validation
# ---------------------------------------------------------------------------

def validate_url(url: str) -> bool:
    """
    Return True if the URL has a recognised scheme and a non-empty netloc.
    """
    try:
        parsed = urlparse(url)
        return parsed.scheme in ("http", "https") and bool(parsed.netloc)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

SEVERITY_SCORES = {
    "OK":         0,
    "SUSPICIOUS": 1,
    "DANGEROUS":  3,
}


def calculate_verdict(results: list[dict]) -> str:
    """
    Aggregate individual check results into a final verdict.

    Score thresholds:
        0       → Safe
        1–2     → Suspicious
        3+      → Dangerous
    """
    total = sum(SEVERITY_SCORES.get(r["severity"], 0) for r in results)

    if total == 0:
        return "SAFE"
    if total <= 2:
        return "SUSPICIOUS"
    return "DANGEROUS"


# ---------------------------------------------------------------------------
# Display
# ---------------------------------------------------------------------------

LABEL_WIDTH = 40


def print_banner() -> None:
    banner = r"""
  ____  _     _     _     _               ____       _            _
 |  _ \| |__ (_)___| |__ (_)_ __   __ _  |  _ \  ___| |_ ___  ___| |_
 | |_) | '_ \| / __| '_ \| | '_ \ / _` | | | | |/ _ \ __/ _ \/ __| __|
 |  __/| | | | \__ \ | | | | | | | (_| | | |_| |  __/ ||  __/ (__| |_
 |_|   |_| |_|_|___/_| |_|_|_| |_|\__, | |____/ \___|\__\___|\___|\__|
                                   |___/
    """
    if HAS_COLOR:
        print(Fore.CYAN + Style.BRIGHT + banner + Style.RESET_ALL)
    else:
        print(banner)


def print_check(label: str, result: dict) -> None:
    icon = _icon(result["severity"])
    severity_tag = result["severity"]
    message = result["message"]

    line = f"  {icon} {label:<{LABEL_WIDTH}} {message}"
    tag  = f"  → {severity_tag}"

    print(_color(line + tag, severity_tag))


def print_verdict(verdict: str) -> None:
    separator = "─" * 60
    print()
    if HAS_COLOR:
        print(Fore.WHITE + Style.BRIGHT + separator + Style.RESET_ALL)
    else:
        print(separator)

    label = f"  Final Verdict: {verdict}"

    if verdict == "SAFE":
        color_verdict = _color(label, "OK")
    elif verdict == "SUSPICIOUS":
        color_verdict = _color(label, "SUSPICIOUS")
    else:
        color_verdict = _color(label, "DANGEROUS")

    print(color_verdict)

    if HAS_COLOR:
        print(Fore.WHITE + Style.BRIGHT + separator + Style.RESET_ALL)
    else:
        print(separator)


# ---------------------------------------------------------------------------
# Main analysis
# ---------------------------------------------------------------------------

def analyze_url(url: str) -> int:
    """
    Run all checks against *url* and print the results.

    Returns:
        0 if SAFE, 1 if SUSPICIOUS, 2 if DANGEROUS.
    """
    print(f"\n  Analysing: {url}\n")

    checks = [
        ("HTTPS Check",           check_https(url)),
        ("IP-Based URL",          check_ip_url(url)),
        ("URL Length",            check_url_length(url)),
        ("URL Shortener",         check_shortener(url)),
        ("Domain Analysis",       check_domain(url)),
        ("Blacklist Check",       check_blacklist(url)),
    ]

    results = []
    for label, result in checks:
        print_check(label, result)
        results.append(result)

    verdict = calculate_verdict(results)
    print_verdict(verdict)

    return {"SAFE": 0, "SUSPICIOUS": 1, "DANGEROUS": 2}.get(verdict, 1)


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishing-detector",
        description="Analyse a URL for phishing indicators.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py --url https://google.com
  python main.py --url http://192.168.1.1/login
  python main.py --url https://bit.ly/abc123
        """,
    )
    parser.add_argument(
        "--url",
        required=True,
        metavar="URL",
        help="The URL to analyse (include the scheme, e.g. https://...)",
    )
    return parser


def main() -> None:
    print_banner()

    parser = build_parser()
    args = parser.parse_args()
    url: str = args.url.strip()

    # Validate before running checks
    if not validate_url(url):
        msg = f"\n  [ERROR] '{url}' is not a valid URL.\n"
        msg += "          Please include the scheme, e.g.  https://example.com\n"
        if HAS_COLOR:
            print(Fore.RED + Style.BRIGHT + msg + Style.RESET_ALL)
        else:
            print(msg)
        sys.exit(3)

    exit_code = analyze_url(url)
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
