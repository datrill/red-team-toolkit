# Red-Team Toolkit

**Red-Team Toolkit** — a lab-focused offensive security toolkit written in Python.  
Designed for learning and demos in a controlled environment (your local machine / VMs).  
Do **not** run this against systems you do not own or have explicit permission to test.

---

## 🚀 Overview

This project bundles several small offensive/learning tools into one repository, plus a Flask dashboard to run them and export reports (Markdown → PDF). It’s intentionally educational — great for practicing web security concepts, building a portfolio, and demonstrating defensive mitigations.

---

## 🔧 Features

- **Port Scanner** — concurrent TCP connect scanning for service discovery.  
- **Header Checker** — detects missing HTTP security headers (CSP, HSTS, X-Frame-Options, etc.).  
- **Form Scanner** — finds HTML forms and performs safe reflection checks (basic XSS/SQLi).  
- **Hash Cracker** — dictionary-based cracker for MD5 / SHA1 / SHA256 and optional bcrypt support. Multiprocessed.  
- **Brute-Force Lab** — Flask login target (with IP-based exponential backoff & lockout) + attacker script (supports X-Forwarded-For simulation).  
- **Wi-Fi Scanner (lab)** — reconnaissance helper using `scapy` (lab-only; do not use on others’ networks).  
- **Report Generator** — compiles scan outputs into a Markdown and PDF report.  
- **Flask Dashboard** — web UI to run scans, view results, and download reports.

---

## ⚠️ Important — Safety & Ethics

This toolkit is strictly for **educational use in controlled labs** (local machines, VMs you own, intentionally vulnerable VMs like Juice Shop / DVWA / Metasploitable).  
**Do NOT** use against third-party systems without explicit written permission. Always follow responsible disclosure and applicable laws.

---

## 🛠️ Requirements

- Python 3.9+
- Recommended: run inside a virtual environment

See `requirements.txt` for Python dependencies.

---

## Installation (quickstart)

```bash
# clone
git clone https://github.com/datrill/red-team-toolkit.git
cd red-team-toolkit

# create virtualenv
python3 -m venv .venv
source .venv/bin/activate

# install deps
pip install -r requirements.txt
