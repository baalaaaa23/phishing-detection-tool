# Phishing Detection System

A lightweight CLI tool that analyses a URL for phishing indicators and outputs a colour-coded risk verdict.

---

## Features

| Check | What it detects |
|---|---|
| HTTPS Check | Plain HTTP (unencrypted) connections |
| IP-Based URL | Raw IPv4/IPv6 address used as host |
| URL Length | Abnormally long URLs (> 75 chars) |
| URL Shortener | Known shortening services (bit.ly, tinyurl, …) |
| Domain Analysis | Brand impersonation, leet substitution, suspicious keywords |
| Blacklist Check | Domain matched against local `data/blacklist.txt` |

---

## Quick Start

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Run the tool
```bash
python main.py --url https://google.com
python main.py --url http://192.168.1.1/login
python main.py --url https://paypa1.com/verify
python main.py --url https://bit.ly/abc123
```

### Sample output
```
  [✓] HTTPS Check                          HTTPS is used (encrypted connection)  → OK
  [!] IP-Based URL                         Raw IP address used as host (192.168.1.1)  → DANGEROUS
  [✓] URL Length                           URL length is 28 chars (≤ 75)  → OK
  [✓] URL Shortener                        No URL shortener detected  → OK
  [✓] Domain Analysis                      No suspicious domain patterns detected  → OK
  [✓] Blacklist Check                      Domain not found in local blacklist  → OK

────────────────────────────────────────────────────────────
  Final Verdict: DANGEROUS
────────────────────────────────────────────────────────────
```

---

## Verdicts

| Score | Verdict |
|---|---|
| 0 | ✅ SAFE |
| 1 – 2 | ⚠️ SUSPICIOUS |
| 3+ | 🚨 DANGEROUS |

Each check contributes to the score:
- `OK` → 0 points
- `SUSPICIOUS` → 1 point
- `DANGEROUS` → 3 points

---

## Project Structure

```
phishing-detection-system/
├── main.py                  # Entry point – CLI interface
├── requirements.txt
├── README.md
├── PRD.md
├── checks/
│   ├── __init__.py
│   ├── ip_check.py
│   ├── length_check.py
│   ├── https_check.py
│   ├── shortener_check.py
│   ├── blacklist_check.py
│   └── domain_check.py
├── data/
│   └── blacklist.txt        # Local phishing domain list
└── tests/
    ├── __init__.py
    ├── test_ip_check.py
    ├── test_length_check.py
    └── test_blacklist_check.py
```

---

## Running Tests

```bash
python -m pytest tests/ -v
```

Or with the built-in runner:
```bash
python -m unittest discover tests
```

---

## Extending the Blacklist

Add domains (one per line) to `data/blacklist.txt`:
```
evil-phish-domain.com
another-scam-site.net
```

Comments start with `#`.

---

## Requirements

- Python 3.8+
- colorama 0.4.6
- requests 2.32.3
