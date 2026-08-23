"""
report.py

Stage 6 of the Network Vulnerability Scanner: take the ranked findings
from Stage 5 and render them into formats an actual human (or another
tool) can use -- a JSON file, a readable console table, and an HTML
report.

CORE CONCEPT
------------
This stage deliberately separates DATA from PRESENTATION: Stage 5
already produced one canonical data structure (a list of ranked finding
dicts + a severity summary). Every output format here is just a
different rendering of that SAME data -- we never recompute or
re-derive findings per format. This is a standard "single source of
truth" pattern: if you ever needed to add a 4th output format (say,
CSV, or a Slack message), you'd write one more render function, not
touch the scanning/ranking logic at all.

Three formats, three different audiences:
  - JSON: for machines. Feeding into another tool, a CI pipeline, or
    just archiving results in a diffable format to track drift between
    scans over time.
  - Console table: for a human watching the scan run interactively --
    optimized for "glance at it in the terminal," so it's intentionally
    denser and less detailed per finding than the other two.
  - HTML: for a human reading it later / sharing it with someone who
    doesn't have this tool installed -- optimized for readability, with
    color-coded severity so the eye is drawn straight to Critical/High
    findings.

DESIGN DECISIONS (interview-relevant)
-----------------------------------------------
- The HTML report is built with plain f-string templating, not a
  templating engine like Jinja2. For a report this structurally simple
  (one summary block + one table), a templating engine would be adding
  a dependency to solve a problem plain string formatting already
  handles fine -- pulling in a library is a trade-off (extra dependency,
  extra concept for an interviewer to ask about) that isn't justified
  here. If the report grew much more complex (nested sections, template
  inheritance, reuse across many report types), Jinja2 would become the
  better call.
- The console table uses the `tabulate` library rather than manual
  string padding, specifically BECAUSE column widths vary a lot here
  (a CVE description can be 10 chars or 200) -- that's exactly the kind
  of alignment bookkeeping a library is worth pulling in for, unlike the
  HTML case above. Worth being able to articulate why one output format
  got a dependency and another deliberately didn't.
- HTML output escapes all user/scan-derived text (host names, CVE
  descriptions, product/version strings) before embedding it in the
  page. CVE descriptions come from NVD and are generally safe, but
  product/version strings are ultimately derived from banners the
  SCANNED HOST sent us in Stage 3 -- a malicious or misconfigured host
  could in principle send a banner containing HTML/script content. Since
  this becomes an HTML file a human will open in a browser, that's a
  real (if narrow) XSS-style risk worth defending against rather than
  assuming scan data is always trustworthy input.

LIMITATIONS / EDGE CASES
-----------------------------------------------
- Reports are written to a local `reports/` directory with a timestamped
  filename -- no report ever overwrites a previous one, which matters if
  you want to compare scans of the same target over time.
- A scan that finds zero CVEs at all still produces a valid report
  (clearly stating "no known CVEs found"), rather than an empty/broken
  file -- an all-clear result is itself a meaningful, reportable outcome.
"""

import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

from tabulate import tabulate

REPORTS_DIR = Path(__file__).parent / "reports"

# Severity -> (ANSI color code for console, hex color for HTML)
_SEVERITY_STYLE = {
    "CRITICAL": ("\033[1;41m", "#7a0000"),   # bold white on red bg / dark red
    "HIGH":     ("\033[1;31m", "#c0392b"),   # bold red / red
    "MEDIUM":   ("\033[1;33m", "#d68910"),   # bold yellow / amber
    "LOW":      ("\033[1;32m", "#27ae60"),   # bold green / green
    "NONE":     ("\033[0;37m", "#7f8c8d"),   # grey / grey
    "UNKNOWN":  ("\033[0;36m", "#2980b9"),   # cyan / blue
}
_ANSI_RESET = "\033[0m"


def _timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")


def _ensure_dir(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)


def build_report_data(scan_metadata: Dict, ranked_results: Dict) -> Dict:
    """
    Assembles the single canonical report structure that every output
    format renders from. `ranked_results` is expected to be the output
    of severity.rank_scan_results(): {"findings": [...], "summary": {...}}.
    """
    return {
        "metadata": scan_metadata,
        "summary": ranked_results["summary"],
        "findings": ranked_results["findings"],
    }


def generate_json_report(report_data: Dict, output_dir: Path = REPORTS_DIR) -> Path:
    """Writes the report as indented JSON -- for machine consumption / archiving."""
    _ensure_dir(output_dir)
    path = output_dir / f"report_{_timestamp()}.json"
    path.write_text(json.dumps(report_data, indent=2))
    return path


def print_console_report(report_data: Dict) -> None:
    """
    Renders the report directly to stdout: a summary line, then a table
    of findings, most critical first (already sorted by Stage 5).
    """
    metadata = report_data["metadata"]
    summary = report_data["summary"]
    findings = report_data["findings"]

    print("=" * 70)
    print(f"  Network Vulnerability Scan Report")
    print(f"  Target: {metadata.get('target', 'N/A')}")
    print(f"  Scanned: {metadata.get('scan_start', 'N/A')}")
    print("=" * 70)

    print("\nSeverity summary:")
    for tier, count in summary.items():
        if count == 0:
            continue
        color, _ = _SEVERITY_STYLE.get(tier, ("", ""))
        print(f"  {color}{tier:8}{_ANSI_RESET}: {count}")

    if not findings:
        print("\nNo known CVEs found for the detected services. "
              "(This means no matches in Stage 4's lookup -- not a "
              "guarantee of no vulnerabilities; see report notes.)")
        return

    print(f"\nFindings ({len(findings)} total), most critical first:\n")
    rows = []
    for f in findings:
        color, _ = _SEVERITY_STYLE.get(f["severity"], ("", ""))
        severity_display = f"{color}{f['severity']}{_ANSI_RESET}"
        score_display = f["cvss_score"] if f["cvss_score"] is not None else "N/A"
        description_short = (f["description"] or "")[:60]
        if f["description"] and len(f["description"]) > 60:
            description_short += "..."
        rows.append([
            severity_display,
            score_display,
            f"{f['host']}:{f['port']}",
            f"{f['product'] or '?'} {f['version'] or ''}".strip(),
            f["cve_id"],
            description_short,
        ])

    print(tabulate(
        rows,
        headers=["Severity", "CVSS", "Host:Port", "Service", "CVE ID", "Description"],
        tablefmt="simple",
    ))


def generate_html_report(report_data: Dict, output_dir: Path = REPORTS_DIR) -> Path:
    """
    Renders the report as a self-contained HTML file (inline CSS, no
    external assets) -- can be opened directly or emailed/shared as-is.
    """
    _ensure_dir(output_dir)
    metadata = report_data["metadata"]
    summary = report_data["summary"]
    findings = report_data["findings"]

    summary_cards = "\n".join(
        f'<div class="card" style="border-color:{_SEVERITY_STYLE.get(tier, ("", "#ccc"))[1]}">'
        f'<div class="card-count">{count}</div><div class="card-label">{html.escape(tier)}</div></div>'
        for tier, count in summary.items() if count > 0
    )

    if findings:
        rows_html = []
        for f in findings:
            _, color = _SEVERITY_STYLE.get(f["severity"], ("", "#ccc"))
            score_display = f["cvss_score"] if f["cvss_score"] is not None else "N/A"
            product_display = html.escape(f"{f['product'] or '?'} {f['version'] or ''}".strip())
            description = html.escape(f["description"] or "")
            references_html = " ".join(
                f'<a href="{html.escape(ref)}" target="_blank" rel="noopener">[ref]</a>'
                for ref in (f.get("references") or [])
            )
            rows_html.append(f"""
            <tr style="border-left: 4px solid {color}">
                <td><span class="badge" style="background:{color}">{html.escape(f['severity'])}</span></td>
                <td>{score_display}</td>
                <td>{html.escape(f['host'])}:{f['port']}</td>
                <td>{product_display}</td>
                <td><strong>{html.escape(f['cve_id'] or '')}</strong></td>
                <td>{description} {references_html}</td>
            </tr>""")
        findings_table = f"""
        <table>
            <thead>
                <tr><th>Severity</th><th>CVSS</th><th>Host:Port</th><th>Service</th><th>CVE ID</th><th>Description</th></tr>
            </thead>
            <tbody>{''.join(rows_html)}</tbody>
        </table>"""
    else:
        findings_table = (
            "<p>No known CVEs found for the detected services. "
            "This reflects no matches in the CVE lookup stage, not a "
            "guarantee of no vulnerabilities.</p>"
        )

    target = html.escape(str(metadata.get("target", "N/A")))
    scan_start = html.escape(str(metadata.get("scan_start", "N/A")))

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Network Vulnerability Scan Report</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif; background: #f5f6fa; color: #2c2c2c; margin: 0; padding: 2rem; }}
  .header {{ background: #1a1a2e; color: white; padding: 1.5rem 2rem; border-radius: 8px; margin-bottom: 1.5rem; }}
  .header h1 {{ margin: 0 0 0.5rem 0; font-size: 1.4rem; }}
  .header p {{ margin: 0.2rem 0; opacity: 0.85; font-size: 0.9rem; }}
  .summary {{ display: flex; gap: 1rem; margin-bottom: 1.5rem; flex-wrap: wrap; }}
  .card {{ background: white; border-left: 6px solid #ccc; border-radius: 6px; padding: 1rem 1.5rem; min-width: 100px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }}
  .card-count {{ font-size: 1.8rem; font-weight: bold; }}
  .card-label {{ font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; color: #666; }}
  table {{ width: 100%; border-collapse: collapse; background: white; border-radius: 8px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }}
  th {{ text-align: left; background: #1a1a2e; color: white; padding: 0.75rem 1rem; font-size: 0.85rem; }}
  td {{ padding: 0.75rem 1rem; border-bottom: 1px solid #eee; font-size: 0.9rem; vertical-align: top; }}
  .badge {{ color: white; padding: 0.2rem 0.6rem; border-radius: 4px; font-size: 0.75rem; font-weight: bold; }}
  a {{ color: #2980b9; }}
</style>
</head>
<body>
  <div class="header">
    <h1>Network Vulnerability Scan Report</h1>
    <p>Target: {target}</p>
    <p>Scanned: {scan_start}</p>
  </div>
  <div class="summary">
    {summary_cards}
  </div>
  {findings_table}
</body>
</html>"""

    path = output_dir / f"report_{_timestamp()}.html"
    path.write_text(page)
    return path


def generate_report(
    scan_metadata: Dict,
    ranked_results: Dict,
    formats: tuple = ("json", "console", "html"),
    output_dir: Path = None,
) -> Dict[str, Path]:
    """
    Public entry point for Stage 6. Renders whichever formats are
    requested from one shared data structure. Returns a dict of
    {format: path} for any file-based formats generated (console has no
    path, it just prints).
    """
    report_data = build_report_data(scan_metadata, ranked_results)
    output_paths = {}
    out_dir = output_dir or REPORTS_DIR

    if "console" in formats:
        print_console_report(report_data)
    if "json" in formats:
        output_paths["json"] = generate_json_report(report_data, output_dir=out_dir)
    if "html" in formats:
        output_paths["html"] = generate_html_report(report_data, output_dir=out_dir)

    return output_paths


if __name__ == "__main__":
    # Standalone demo reusing Stage 5's sample data, so this file can be
    # tested independently of a live scan.
    from severity import rank_scan_results

    sample_scan_results = {
        "192.168.1.10": [
            {
                "port": 22, "protocol": "tcp", "service": "ssh",
                "product": "OpenSSH", "version": "7.2",
                "cves": [
                    {"cve_id": "CVE-2016-10009", "cvss_score": 7.2, "cvss_version": "3.1",
                     "description": "Untrusted search path in ssh-agent in OpenSSH before 7.4 allows remote attackers to execute arbitrary local PKCS#11 modules.",
                     "references": ["https://www.openssh.com/txt/release-7.4"], "published": "2017-01-05"},
                ],
            },
            {
                "port": 80, "protocol": "tcp", "service": "http",
                "product": "Apache", "version": "2.4.49",
                "cves": [
                    {"cve_id": "CVE-2021-41773", "cvss_score": 9.8, "cvss_version": "3.1",
                     "description": "Path traversal and RCE in Apache HTTP Server 2.4.49.",
                     "references": ["https://httpd.apache.org/security/vulnerabilities_24.html"], "published": "2021-10-05"},
                ],
            },
        ],
        "192.168.1.20": [
            {
                "port": 445, "protocol": "tcp", "service": "smb",
                "product": "Samba", "version": "3.6.3",
                "cves": [
                    {"cve_id": "CVE-2012-1182", "cvss_score": None, "cvss_version": None,
                     "description": "Unscored legacy CVE example for demo purposes.",
                     "references": [], "published": "2012-03-01"},
                ],
            },
        ],
    }

    metadata = {
        "target": "192.168.1.0/24",
        "scan_start": datetime.now(timezone.utc).isoformat(),
        "hosts_scanned": ["192.168.1.10", "192.168.1.20"],
    }

    ranked = rank_scan_results(sample_scan_results)
    paths = generate_report(metadata, ranked, formats=("console", "json", "html"))

    print("\n[+] Reports written:")
    for fmt, path in paths.items():
        print(f"    {fmt}: {path}")