"""
severity.py

Stage 5 of the Network Vulnerability Scanner: take the raw CVE findings
from Stage 4 (scattered across hosts and services) and turn them into a
single, prioritized list -- the most critical issues first -- which is
what actually makes a vulnerability report useful. A report listing 200
CVEs in random order is not something anyone can act on; a report that
says "these 3 are Critical, fix them first" is.

CORE CONCEPT
------------
CVSS (Common Vulnerability Scoring System) gives every CVE a numeric
base score from 0.0 to 10.0. NIST/FIRST define standard bands that map
that score to a severity label:

    9.0 - 10.0  ->  CRITICAL
    7.0 -  8.9  ->  HIGH
    4.0 -  6.9  ->  MEDIUM
    0.1 -  3.9  ->  LOW
    0.0         ->  NONE
    (no score)  ->  UNKNOWN

This is the same tiering real vulnerability management tools (Nessus,
Qualys, OpenVAS) use to drive their "fix this first" prioritization, so
it's a fair thing to reference in an interview as an industry-standard
approach rather than something invented for this project.

DESIGN DECISION: we compute severity from the numeric score ourselves,
rather than trusting Stage 4's `cvss_severity` string directly. NVD's
`baseSeverity` label depends on WHICH CVSS version scored the CVE --
CVSS v2 only has three tiers (Low/Medium/High, no Critical, and its
score bands don't line up exactly with v3's). Since a single scan can
turn up a mix of old CVEs (v2-scored) and new ones (v3-scored), computing
severity from the raw score against one consistent set of v3-style bands
gives every finding in the report a directly comparable severity, instead
of silently mixing two different labeling systems.

SORTING
-------
Findings are sorted by severity tier first (Critical > High > Medium >
Low > None > Unknown), then by exact CVSS score descending within a tier,
so a 8.9 High still ranks above a 7.0 High. Unscored ("Unknown") findings
are pushed to the bottom rather than dropped -- an unscored CVE isn't
necessarily unimportant, it's just something NVD hasn't finished
analyzing yet, so it still deserves a place in the report, just not at
the top competing with confirmed Critical findings.

LIMITATIONS / EDGE CASES (interview-relevant)
-----------------------------------------------
- CVSS measures the vulnerability's INHERENT severity, not this specific
  network's actual exposure. A Critical CVE on a service that's only
  reachable from an isolated internal VLAN is a different real-world risk
  than the same CVE on an internet-facing host -- CVSS alone can't know
  that. Real risk-based prioritization also weighs exploitability
  (is there a public exploit?), asset criticality, and network exposure,
  which is a reasonable "if I extended this further" answer in an
  interview.
- Because Stage 4's CVE matches come from keyword search (not structured
  CPE matching), a "Critical" finding here might be a false positive from
  an imprecise text match. Severity ranking sorts what Stage 4 found; it
  doesn't and can't re-validate that Stage 4's matches are actually
  correct.
- Services with zero CVE matches simply don't produce findings rows here
  -- that's a feature, not a gap (Stage 6's report can separately note
  "N services scanned, 0 known CVEs" for those), but it's worth being
  explicit that "no findings" and "not vulnerable" aren't the same
  guarantee.
"""

from typing import Dict, List, Optional

# Severity tiers in priority order -- index = sort rank (0 is highest
# priority). Kept as an ordered list (not just a dict) so both the
# labels and their relative ordering live in one place.
SEVERITY_TIERS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"]
_SEVERITY_RANK = {tier: i for i, tier in enumerate(SEVERITY_TIERS)}


def score_to_severity(score: Optional[float]) -> str:
    """
    Map a raw CVSS base score to a standardized severity tier, using
    CVSS v3-style bands regardless of which CVSS version actually
    produced the score (see module docstring for why).
    """
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "NONE"


def flatten_findings(scan_results: Dict[str, List[Dict]]) -> List[Dict]:
    """
    Flattens the nested scan structure (host -> services -> cves) into a
    single flat list of finding rows, one row per (host, port, CVE)
    combination. This flat shape is what both this module's ranking and
    Stage 6's report generation actually want to work with.

    Expected input shape (what Stage 4's lookup_cves_for_services()
    output looks like, keyed by host):

        {
            "192.168.1.10": [
                {
                    "port": 22, "protocol": "tcp", "service": "ssh",
                    "product": "OpenSSH", "version": "7.2",
                    "cves": [
                        {"cve_id": "CVE-2016-10009", "cvss_score": 7.2, ...},
                        ...
                    ]
                },
                ...
            ],
            ...
        }
    """
    findings = []
    for host, services in scan_results.items():
        for service in services:
            for cve in service.get("cves", []):
                findings.append({
                    "host": host,
                    "port": service.get("port"),
                    "protocol": service.get("protocol", "tcp"),
                    "service": service.get("service"),
                    "product": service.get("product"),
                    "version": service.get("version"),
                    "cve_id": cve.get("cve_id"),
                    "cvss_score": cve.get("cvss_score"),
                    "cvss_version": cve.get("cvss_version"),
                    "severity": score_to_severity(cve.get("cvss_score")),
                    "description": cve.get("description"),
                    "references": cve.get("references", []),
                    "published": cve.get("published"),
                })
    return findings


def rank_findings(findings: List[Dict]) -> List[Dict]:
    """
    Sorts findings by severity tier (Critical first), then by exact
    CVSS score descending within a tier, then by host/port for stable,
    predictable ordering among ties.
    """
    def sort_key(finding):
        tier_rank = _SEVERITY_RANK.get(finding["severity"], len(SEVERITY_TIERS))
        score = finding["cvss_score"] if finding["cvss_score"] is not None else -1
        return (tier_rank, -score, finding["host"], finding["port"] or 0)

    return sorted(findings, key=sort_key)


def summarize_by_severity(findings: List[Dict]) -> Dict[str, int]:
    """
    Returns a count of findings per severity tier, in tier priority
    order -- e.g. for a report header like "3 Critical, 7 High, 12 Medium".
    """
    counts = {tier: 0 for tier in SEVERITY_TIERS}
    for finding in findings:
        counts[finding["severity"]] += 1
    return counts


def rank_scan_results(scan_results: Dict[str, List[Dict]]) -> Dict:
    """
    Convenience entry point tying flatten + rank + summarize together --
    what Stage 6 (and eventually the CLI wrapper) will actually call.
    """
    findings = flatten_findings(scan_results)
    ranked = rank_findings(findings)
    summary = summarize_by_severity(ranked)
    return {"findings": ranked, "summary": summary}


if __name__ == "__main__":
    # Standalone demo using representative sample data -- in the real
    # pipeline this input comes from Stage 4's lookup_cves_for_services(),
    # keyed by host.
    sample_scan_results = {
        "192.168.1.10": [
            {
                "port": 22, "protocol": "tcp", "service": "ssh",
                "product": "OpenSSH", "version": "7.2",
                "cves": [
                    {"cve_id": "CVE-2016-10009", "cvss_score": 7.2,
                     "cvss_version": "3.1", "description": "Untrusted search path in ssh-agent...",
                     "references": [], "published": "2017-01-05"},
                    {"cve_id": "CVE-2016-10010", "cvss_score": 6.9,
                     "cvss_version": "3.1", "description": "Privilege escalation via PKCS#11...",
                     "references": [], "published": "2017-01-05"},
                ],
            },
            {
                "port": 80, "protocol": "tcp", "service": "http",
                "product": "Apache", "version": "2.4.49",
                "cves": [
                    {"cve_id": "CVE-2021-41773", "cvss_score": 9.8,
                     "cvss_version": "3.1", "description": "Path traversal and RCE in Apache HTTP Server 2.4.49...",
                     "references": [], "published": "2021-10-05"},
                ],
            },
        ],
        "192.168.1.20": [
            {
                "port": 445, "protocol": "tcp", "service": "smb",
                "product": "Samba", "version": "3.6.3",
                "cves": [
                    {"cve_id": "CVE-2012-1182", "cvss_score": None,
                     "cvss_version": None, "description": "Unscored legacy CVE example...",
                     "references": [], "published": "2012-03-01"},
                ],
            },
        ],
    }

    result = rank_scan_results(sample_scan_results)

    print("[+] Severity summary:")
    for tier, count in result["summary"].items():
        if count:
            print(f"    {tier}: {count}")

    print("\n[+] Ranked findings (most critical first):")
    for f in result["findings"]:
        score = f["cvss_score"] if f["cvss_score"] is not None else "N/A"
        print(f"    [{f['severity']:8}] {f['cve_id']:16} CVSS {score:>4}  "
              f"{f['host']}:{f['port']} ({f['product']} {f['version']})")