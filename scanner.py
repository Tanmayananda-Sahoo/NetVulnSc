"""
scanner.py

Stage 7 of the Network Vulnerability Scanner: the CLI entry point that
orchestrates Stages 1-6 into a single command:

    python scanner.py --target 192.168.1.0/24

CORE CONCEPT
------------
Every previous stage was built and tested as an independent, pure-ish
function (discover_hosts(), scan_host(), detect_services(),
lookup_cves_for_services(), rank_scan_results(), generate_report()) --
none of them know about each other, and none of them touch argparse or
stdin. That separation is what makes this file possible to write simply:
scanner.py's ONLY job is orchestration -- parse arguments, call each
stage in order, pass its output as the next stage's input, handle
per-stage failures without crashing the whole run, and hand the final
result to Stage 6. This is a standard pipeline architecture, and it's
exactly the kind of thing worth diagramming on a whiteboard in an
interview: boxes with arrows, each box independently testable (which is
also literally why this project could be built and verified one stage
at a time).

WHY AN EXPLICIT AUTHORIZATION GATE
-----------------------------------
Beyond the README's authorization notice, this script REQUIRES the user
to either pass `--authorized` or interactively confirm before it will
scan anything. This isn't just a legal CYA -- it's a deliberate design
choice that mirrors how real offensive-security tooling (e.g. commercial
pentest platforms) gates scan execution behind explicit scope
confirmation, precisely because port/vuln scanning against systems you
don't have permission for is illegal in most jurisdictions regardless of
intent.

ORCHESTRATION DESIGN DECISIONS (interview-relevant)
-----------------------------------------------------
- Per-host error isolation: if Stage 2/3/4 throws on one host (a flaky
  connection, an unexpected response), that host is skipped with a
  warning and the scan continues -- one bad host shouldn't discard
  results already gathered for every other host in the range.
- `--skip-cve` exists because Stages 4-5 (CVE lookup) are the slow,
  rate-limited part of the whole pipeline (NVD's public API). A fast
  "just tell me what's open and what's running" recon mode, without
  waiting on NVD, is a genuinely useful separate use case -- and cleanly
  supporting it here is a direct payoff of keeping stages decoupled.
- Ports are resolved once up front (via Stage 2's parse_port_range) and
  reused for every host, rather than re-parsed per host.
"""

import argparse
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from host_discovery import discover_hosts
from port_scanner import scan_host, parse_port_range, COMMON_PORTS
from service_detection import detect_services
from cve_lookup import lookup_cves_for_services
from severity import rank_scan_results
from report import generate_report

AUTHORIZATION_WARNING = """
==============================================================================
  AUTHORIZATION REQUIRED

  Only scan networks/hosts you own or have EXPLICIT WRITTEN AUTHORIZATION
  to test. Unauthorized scanning is illegal in most jurisdictions (e.g.
  under the U.S. Computer Fraud and Abuse Act, UK Computer Misuse Act,
  and similar laws elsewhere), regardless of intent.
==============================================================================
"""


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scanner.py",
        description="Network Vulnerability Scanner -- discovers hosts, open ports, "
                     "running services, and known CVEs, then produces a "
                     "severity-ranked report.",
        epilog="Example: python scanner.py --target 192.168.1.0/24 --authorized",
    )
    parser.add_argument(
        "--target", required=True,
        help="Target IP, CIDR range, or nmap-style hyphen range "
             "(e.g. 192.168.1.10, 192.168.1.0/24, 192.168.1.1-50)",
    )
    parser.add_argument(
        "--ports", default=None,
        help="Ports to scan: single/list/range, e.g. '80', '22,80,443', '1-1024'. "
             f"Defaults to the {len(COMMON_PORTS)} most common ports if omitted.",
    )
    parser.add_argument(
        "--skip-cve", action="store_true",
        help="Skip CVE lookup (Stages 4-5) for a faster recon-only scan "
             "(discovery + ports + services only). Useful since NVD lookups "
             "are rate-limited and can be slow.",
    )
    parser.add_argument(
        "--formats", nargs="+", choices=["json", "console", "html"],
        default=["console", "json", "html"],
        help="Report format(s) to generate. Default: all three.",
    )
    parser.add_argument(
        "--output-dir", default=None,
        help="Directory to write report files to (default: ./reports)",
    )
    parser.add_argument(
        "--authorized", action="store_true",
        help="Confirm you have authorization to scan the target, skipping "
             "the interactive confirmation prompt. Required for non-interactive/"
             "scripted use.",
    )
    return parser


def confirm_authorization(args: argparse.Namespace) -> bool:
    """
    Gate scan execution behind explicit authorization. --authorized skips
    the interactive prompt (needed for scripted/CI use); otherwise we
    require a typed "yes" -- a stray Enter keypress should not start a
    scan.
    """
    print(AUTHORIZATION_WARNING)
    if args.authorized:
        print(f"[*] --authorized flag provided. Proceeding to scan {args.target}.\n")
        return True

    response = input(
        f"Do you own {args.target} or have explicit written authorization "
        f"to scan it? Type 'yes' to proceed: "
    ).strip().lower()
    return response == "yes"


def run_scan(target: str, ports: list, skip_cve: bool) -> dict:
    """
    Runs Stages 1-4 (or 1-3 if skip_cve) across the target range.
    Returns a dict of {host: [service_dicts]}, the shape Stage 5 expects.
    Per-host failures are caught and logged rather than aborting the
    whole scan.
    """
    print(f"\n[*] Stage 1: Host discovery on {target} ...")
    live_hosts = discover_hosts(target)
    print(f"[+] {len(live_hosts)} live host(s): {', '.join(live_hosts) or '(none)'}")

    scan_results = {}
    for host in live_hosts:
        try:
            print(f"\n[*] Stage 2: Port scanning {host} ...")
            open_ports_info = scan_host(host, ports)
            open_port_numbers = [p["port"] for p in open_ports_info]
            print(f"[+] {host}: {len(open_port_numbers)} open port(s)")
            if not open_port_numbers:
                scan_results[host] = []
                continue

            print(f"[*] Stage 3: Service detection on {host} ...")
            services = detect_services(host, open_port_numbers)

            if not skip_cve:
                print(f"[*] Stage 4: CVE lookup for {host} "
                      f"(this can take a while due to NVD rate limits) ...")
                services = lookup_cves_for_services(services)
            else:
                for s in services:
                    s["cves"] = []

            scan_results[host] = services

        except Exception as exc:
            print(f"[!] Error scanning {host}, skipping this host: {exc}")
            continue

    return scan_results


def main():
    parser = build_arg_parser()
    args = parser.parse_args()

    if not confirm_authorization(args):
        print("\n[!] Authorization not confirmed. Exiting without scanning.")
        sys.exit(1)

    ports = parse_port_range(args.ports) if args.ports else COMMON_PORTS

    scan_start = datetime.now(timezone.utc)
    start_time = time.time()

    scan_results = run_scan(args.target, ports, args.skip_cve)

    elapsed = time.time() - start_time
    scan_end = datetime.now(timezone.utc)

    print(f"\n[*] Stage 5: Ranking findings by severity ...")
    ranked = rank_scan_results(scan_results)

    metadata = {
        "target": args.target,
        "ports_scanned": ports,
        "hosts_scanned": list(scan_results.keys()),
        "scan_start": scan_start.isoformat(),
        "scan_end": scan_end.isoformat(),
        "duration_seconds": round(elapsed, 2),
        "cve_lookup_skipped": args.skip_cve,
    }

    print(f"[*] Stage 6: Generating report(s) ({', '.join(args.formats)}) ...\n")
    output_dir = Path(args.output_dir) if args.output_dir else None
    paths = generate_report(metadata, ranked, formats=tuple(args.formats), output_dir=output_dir)

    print(f"\n[+] Scan complete in {elapsed:.2f}s.")
    for fmt, path in paths.items():
        print(f"    {fmt}: {path}")


if __name__ == "__main__":
    main()