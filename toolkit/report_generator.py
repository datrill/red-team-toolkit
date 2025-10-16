
#!/usr/bin/env python3
"""
Report Generator
Combines results from port_scanner, header_checker, and form_scanner into a Markdown and PDF report.
"""

import json
import markdown2
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.pagesizes import A4
import argparse
from datetime import datetime

def generate_markdown(report_data: dict) -> str:
    """Generate a Markdown report string from collected data"""
    md = []
    md.append(f"# Web Security Scan Report\n")
    md.append(f"**Generated at:** {datetime.utcnow().isoformat()}Z\n")

    # Host Info
    md.append("## Host Information")
    if "port_scan" in report_data:
        ps = report_data["port_scan"]
        md.append(f"- **Host**: {ps.get('host')}")
        md.append(f"- **IP**: {ps.get('ip')}")
        md.append(f"- **Ports Scanned**: {ps.get('scanned_ports')}")
        md.append(f"- **Open Ports**:")
        if ps.get("open_ports"):
            for p in ps["open_ports"]:
                md.append(f"  - {p['port']} ({p['service']})")
        else:
            md.append("  - None found")

    # Header Checker
    if "headers" in report_data:
        hc = report_data["headers"]
        md.append("\n## Security Headers")
        md.append(f"- **Status Code**: {hc.get('status_code')}")
        md.append("### Found Headers")
        for k, v in hc.get("found_headers", {}).items():
            md.append(f"- {k}: {v}")
        md.append("### Missing Headers")
        for k, v in hc.get("missing_headers", {}).items():
            md.append(f"- {k}: {v}")

    # Form Scanner
    if "forms" in report_data:
        fs = report_data["forms"]
        md.append("\n## Form Vulnerability Scan")
        md.append(f"- **Forms Found**: {fs.get('forms_found')}")
        for r in fs.get("results", []):
            md.append(f"### Form #{r['form_number']}")
            md.append(f"- **Action**: {r['action']}")
            md.append(f"- **Method**: {r['method']}")
            md.append(f"- **Inputs**: {r['inputs']}")
            md.append(f"- **XSS Vulnerable?** {r['xss_vulnerable']}")
            md.append(f"- **SQLi Vulnerable?** {r['sqli_vulnerable']}")

    return "\n".join(md)

def save_markdown(md_text: str, filename: str):
    with open(filename, "w") as f:
        f.write(md_text)

def save_pdf(md_text: str, filename: str):
    html = markdown2.markdown(md_text)
    styles = getSampleStyleSheet()
    doc = SimpleDocTemplate(filename, pagesize=A4)
    story = []
    for line in html.split("\n"):
        if line.strip():
            story.append(Paragraph(line, styles["Normal"]))
            story.append(Spacer(1, 12))
    doc.build(story)

def main():
    parser = argparse.ArgumentParser(description="Generate Markdown/PDF security report from JSON inputs.")
    parser.add_argument("--port-scan", help="Port scan JSON file")
    parser.add_argument("--headers", help="Header check JSON file")
    parser.add_argument("--forms", help="Form scan JSON file")
    parser.add_argument("--out-md", default="report.md", help="Output Markdown file")
    parser.add_argument("--out-pdf", default="report.pdf", help="Output PDF file")
    args = parser.parse_args()

    report_data = {}
    if args.port_scan:
        with open(args.port_scan) as f:
            report_data["port_scan"] = json.load(f)
    if args.headers:
        with open(args.headers) as f:
            report_data["headers"] = json.load(f)
    if args.forms:
        with open(args.forms) as f:
            report_data["forms"] = json.load(f)

    md_text = generate_markdown(report_data)
    save_markdown(md_text, args.out_md)
    save_pdf(md_text, args.out_pdf)

    print(f"✅ Report generated: {args.out_md}, {args.out_pdf}")

if __name__ == "__main__":
    main()
