#!/usr/bin/env python3
"""
Form Vulnerability Scanner
- Detects forms on a page
- Tests for simple XSS and SQLi injection patterns
Usage:
  python form_scanner.py --url http://testphp.vulnweb.com/
"""

import requests
from bs4 import BeautifulSoup
import argparse
import json
from urllib.parse import urljoin
from datetime import datetime

# Payloads to test (basic, safe patterns)
XSS_PAYLOADS = ["<script>alert(1)</script>", "'\"><img src=x onerror=alert(1)>"]
SQLI_PAYLOADS = ["' OR '1'='1", "'; DROP TABLE users; --"]

def get_forms(url):
    """Extract all forms from a given URL"""
    soup = BeautifulSoup(requests.get(url).content, "html.parser")
    return soup.find_all("form")

def get_form_details(form):
    """Extract details (action, method, inputs) from a form"""
    details = {}
    action = form.attrs.get("action")
    method = form.attrs.get("method", "get").lower()
    inputs = []
    for input_tag in form.find_all(["input", "textarea"]):
        input_type = input_tag.attrs.get("type", "text")
        input_name = input_tag.attrs.get("name")
        inputs.append({"type": input_type, "name": input_name})
    details["action"] = action
    details["method"] = method
    details["inputs"] = inputs
    return details

def test_form(url, form_details, payloads):
    """Submit payloads to a form and check for reflections in the response"""
    target_url = urljoin(url, form_details["action"])
    is_vulnerable = False
    found_payloads = []

    for payload in payloads:
        data = {}
        for input_tag in form_details["inputs"]:
            if input_tag["name"]:
                data[input_tag["name"]] = payload

        if form_details["method"] == "post":
            res = requests.post(target_url, data=data)
        else:
            res = requests.get(target_url, params=data)

        if payload in res.text:
            is_vulnerable = True
            found_payloads.append(payload)

    return is_vulnerable, found_payloads

def scan_forms(url):
    """Main function: find forms and test them"""
    forms = get_forms(url)
    results = []

    for i, form in enumerate(forms, start=1):
        form_details = get_form_details(form)
        form_report = {"form_number": i, "action": form_details["action"], "method": form_details["method"], "inputs": form_details["inputs"]}

        # Test for XSS
        xss_vuln, xss_payloads = test_form(url, form_details, XSS_PAYLOADS)
        if xss_vuln:
            form_report["xss_vulnerable"] = True
            form_report["xss_payloads"] = xss_payloads
        else:
            form_report["xss_vulnerable"] = False

        # Test for SQLi
        sqli_vuln, sqli_payloads = test_form(url, form_details, SQLI_PAYLOADS)
        if sqli_vuln:
            form_report["sqli_vulnerable"] = True
            form_report["sqli_payloads"] = sqli_payloads
        else:
            form_report["sqli_vulnerable"] = False

        results.append(form_report)

    return {
        "url": url,
        "forms_found": len(forms),
        "results": results,
        "timestamp": datetime.utcnow().isoformat() + "Z"
    }

def main():
    parser = argparse.ArgumentParser(description="Scan website forms for basic XSS/SQLi vulnerabilities.")
    parser.add_argument("--url", required=True, help="Target URL")
    parser.add_argument("--out", default=None, help="Optional JSON output file")
    args = parser.parse_args()

    results = scan_forms(args.url)

    print(f"Scanned {results['url']} — Found {results['forms_found']} forms.\n")
    for r in results["results"]:
        print(f"Form #{r['form_number']} (method={r['method']}, action={r['action']})")
        print(f"  Inputs: {r['inputs']}")
        print(f"  XSS Vulnerable? {r['xss_vulnerable']}")
        print(f"  SQLi Vulnerable? {r['sqli_vulnerable']}\n")

    if args.out:
        with open(args.out, "w") as f:
            json.dump(results, f, indent=2)
        print(f"Results saved to {args.out}")

if __name__ == "__main__":
    main()