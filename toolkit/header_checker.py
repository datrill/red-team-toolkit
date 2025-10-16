#!/usr/bin/env python3
"""
HTTP Security Header Checker
Usage:
  python header_checker.py --url https://example.com
"""

import requests
import argparse
import json
from datetime import datetime

# List of important security headers and why they matter
SECURITY_HEADERS = {
    "Content-Security-Policy": "Helps prevent XSS by controlling scripts & resources.",
    "X-Frame-Options": "Prevents clickjacking attacks (embedding site in iframes).",
    "Strict-Transport-Security": "Forces HTTPS, prevents downgrade attacks.",
    "X-Content-Type-Options": "Stops MIME-sniffing attacks.",
    "Referrer-Policy": "Controls how much referrer info is shared.",
    "Permissions-Policy": "Controls access to camera, mic, geolocation, etc."
}

def check_headers(url: str, timeout: float = 5.0) -> dict:
    try:
        response = requests.get(url, timeout=timeout, allow_redirects=True, verify=True)
    except requests.RequestException as e:
        return {
            "url": url,
            "error": str(e),
            "checked_at": datetime.utcnow().isoformat() + "Z"
        }

    found_headers = {}
    missing_headers = {}

    for header, description in SECURITY_HEADERS.items():
        if header in response.headers:
            found_headers[header] = response.headers[header]
        else:
            missing_headers[header] = description

    result = {
        "url": url,
        "status_code": response.status_code,
        "found_headers": found_headers,
        "missing_headers": missing_headers,
        "timestamp": datetime.utcnow().isoformat() + "Z"
    }
    return result


def main():
    parser = argparse.ArgumentParser(description="Check HTTP security headers for a website.")
    parser.add_argument("--url", required=True, help="Target URL (example: https://example.com)")
    parser.add_argument("--out", default=None, help="Optional JSON output file")
    args = parser.parse_args()

    result = check_headers(args.url)

    print(f"Scanned {result['url']} (status {result.get('status_code', 'N/A')})")
    print("\n[+] Found Security Headers:")
    for k, v in result["found_headers"].items():
        print(f"  {k}: {v}")

    print("\n[-] Missing Security Headers:")
    for k, v in result["missing_headers"].items():
        print(f"  {k} — {v}")

    if args.out:
        with open(args.out, "w") as f:
            json.dump(result, f, indent=2)
        print(f"\nResults saved to {args.out}")


if __name__ == "__main__":
    main()