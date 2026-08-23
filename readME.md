# Network Vulnerability Scanner

A modular Python tool that discovers live hosts on a network, scans them
for open ports, fingerprints running services/versions, cross-references
those against known CVEs, and produces a severity-ranked vulnerability
report.

## ⚠️ Authorization notice

**Only run this tool against networks and hosts you own, or for which you
have explicit written authorization to test.** Port scanning and
vulnerability scanning against systems you don't have permission to test
is illegal in most jurisdictions (e.g. under the U.S. Computer Fraud and
Abuse Act, UK Computer Misuse Act, and similar laws elsewhere), even if
no damage is caused. Use this against your own lab environment, your own
home network, or systems covered by a signed pentest engagement /
bug bounty scope only.

## Status

This project is being built incrementally, stage by stage:

- [x] Stage 1: Host discovery (`host_discovery.py`)
- [x] Stage 2: Port scanning (`port_scanner.py`)
- [x] Stage 3: Service & version detection (`service_detection.py`)
- [x] Stage 4: CVE lookup (`cve_lookup.py`)
- [x] Stage 5: Severity ranking (`severity.py`)
- [x] Stage 6: Report generation (`report.py`)
- [ ] Stage 3: Service & version detection
- [ ] Stage 4: CVE lookup
- [ ] Stage 5: Severity ranking
- [ ] Stage 6: Report generation
- [ ] Stage 7: CLI wrapper

## Setup

```bash
pip install -r requirements.txt
```

nmap is used as the preferred backend where possible (install it
separately -- `apt install nmap` / `brew install nmap` / download from
nmap.org). The tool falls back to pure-Python methods if nmap isn't
installed, at reduced accuracy/speed.

## Stage 1: Host discovery

```bash
python host_discovery.py 192.168.1.0/24
```

Identifies which hosts in a target range are actually alive, so later
stages don't waste time scanning dead IP space. See the module docstring
in `host_discovery.py` for the ARP vs ICMP vs TCP discovery trade-offs.

## Stage 2: Port scanning

```bash
python port_scanner.py 192.168.1.10                # top ~20 common ports
python port_scanner.py 192.168.1.10 1-1024          # port range
python port_scanner.py 192.168.1.10 22,80,443       # specific ports
```

For each live host, finds which TCP ports are open using a threaded scan
(hundreds of connection attempts in flight at once, instead of one at a
time). Uses nmap (SYN scan if running as root, connect scan otherwise) if
installed, with a pure-Python threaded `socket` connect-scan fallback
otherwise. See the module docstring in `port_scanner.py` for the
connect-scan vs SYN-scan trade-off and other limitations (UDP is out of
scope, filtered ports vs closed ports, etc).

## Stage 3: Service & version detection

```bash
python service_detection.py 192.168.1.10 22,80,443
```

For each open port, identifies the running service and version (e.g.
port 22 -> "OpenSSH 8.9p1") -- this is the data Stage 4 needs to look up
CVEs. Uses `nmap -sV` (which probes with a large signature database) if
installed, with a pure-Python banner-grabbing fallback otherwise. See the
module docstring in `service_detection.py` for why banner-derived
versions should be treated as a strong hint rather than ground truth,
and the TLS/non-standard-port limitations of the fallback.

## Stage 4: CVE lookup

```bash
python cve_lookup.py OpenSSH 7.2
```

Takes a `(product, version)` pair from Stage 3 and searches the NVD
(National Vulnerability Database) API for known CVEs. Results are cached
locally (`reports/cve_cache.json`) and requests are rate-limited/retried
with backoff to respect NVD's strict public API limits (5 req/30s
without a key, 50 req/30s with one -- set the `NVD_API_KEY` environment
variable to use a key: get one free at
https://nvd.nist.gov/developers/request-an-api-key).

Uses keyword search rather than structured CPE matching (see the module
docstring in `cve_lookup.py` for why), so treat findings as leads to
verify, not confirmed vulnerabilities. Services with no detected version
are skipped rather than searched by product name alone, to avoid noise.

**Note:** the NVD API isn't reachable from the sandbox this project was
built in, so this stage was tested with mocked API responses shaped
exactly like NVD's real schema (parsing, caching, and the 429
backoff/retry logic all verified this way). Test it against the live API
on your own machine before relying on it.

## Stage 5: Severity ranking

```bash
python severity.py
```

Takes the flat pile of CVE findings from Stage 4 and turns it into a
single, prioritized list -- Critical findings first, sorted by exact
CVSS score within each tier. Severity is computed from the raw CVSS
score using standard NIST/FIRST bands (9.0+ = Critical, 7.0-8.9 = High,
etc.) rather than trusting NVD's severity label directly, since that
label's meaning depends on which CVSS version scored the CVE. See the
module docstring in `severity.py` for the full tier table and why CVSS
alone isn't the same as real-world risk (network exposure, exploit
availability, and asset criticality all matter too, and are out of scope
here).

The standalone run above uses representative sample data to demonstrate
ranking, since this stage doesn't do any scanning itself -- it consumes
Stage 4's output.

## Stage 6: Report generation

```bash
python report.py
```

Renders Stage 5's ranked findings into three formats from one shared
data structure (`build_report_data()`):

- **JSON** (`reports/report_<timestamp>.json`) -- for machines/archiving.
- **Console table** -- printed directly, color-coded by severity, for
  watching a scan run interactively.
- **HTML** (`reports/report_<timestamp>.html`) -- self-contained
  (inline CSS, no external assets), color-coded, safe to open directly
  or share. All scan-derived text is HTML-escaped before rendering,
  since product/version strings ultimately come from banners the
  scanned host sent us -- not assumed-safe input.

Reports are timestamped and never overwritten, so you can compare scans
of the same target over time. A scan with zero CVE findings still
produces a valid, clearly-labeled "all clear" report in every format.

## Stage 7: CLI wrapper

```bash
python scanner.py --target 192.168.1.0/24 --authorized
```

Ties every stage together into one command. Full option list: `python
scanner.py --help`. Key flags:

- `--target` (required) -- IP, CIDR, or hyphen range.
- `--ports` -- defaults to the ~20 most common ports if omitted.
- `--skip-cve` -- fast recon-only mode, skips the rate-limited NVD lookup.
- `--formats json console html` -- pick any subset (default: all three).
- `--output-dir` -- where to write report files (default: `./reports`).
- `--authorized` -- confirms you have permission to scan the target,
  skipping the interactive "type yes to proceed" prompt. Without this
  flag, the tool always asks for explicit confirmation before scanning
  anything -- it will not scan silently.

Example, recon-only against a single host on a custom port set, only
generating JSON:

```bash
python scanner.py --target 192.168.1.10 --ports 1-1024 --skip-cve \
  --formats json --authorized
```

### Architecture

Every stage (`host_discovery.py`, `port_scanner.py`,
`service_detection.py`, `cve_lookup.py`, `severity.py`, `report.py`) is
an independently testable module with no knowledge of the others.
`scanner.py` is the only file that imports and orchestrates all of them
-- parsing CLI args, calling each stage in order, and passing one
stage's output as the next stage's input. Per-host failures are caught
and logged rather than aborting the whole scan.