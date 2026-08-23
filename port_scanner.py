"""
port_scanner.py

Stage 2 of the Network Vulnerability Scanner: given a live host (from
Stage 1), find which TCP ports are open.

CORE CONCEPT
------------
Port scanning works by attempting to talk to a port and seeing how it
responds. There are two classic techniques:

  - TCP Connect scan (-sT in nmap terms): complete the full TCP 3-way
    handshake (SYN -> SYN/ACK -> ACK). If the handshake completes, the
    port is open. This is what a normal `socket.connect()` call does.
    It's slower and noisier (it fully establishes a connection, which
    gets logged by the target and shows up in application-level logs,
    not just firewall logs) but it requires NO special privileges --
    any unprivileged user can do it. This is what our pure-Python
    fallback uses.

  - TCP SYN scan / "half-open" scan (-sS in nmap terms): send a SYN,
    see if you get a SYN/ACK back (port open) or RST (port closed),
    then send a RST instead of completing the handshake. Faster and
    stealthier since a full connection is never established (many
    apps never log it), but it requires crafting raw packets, which
    needs root/Administrator + CAP_NET_RAW on Linux. This is what
    nmap uses by default when run as root, and what our nmap backend
    uses when the script has sufficient privileges.

WHY THREADING MATTERS
----------------------
Scanning ports sequentially -- one socket connect, wait for the timeout
or response, then the next -- is the single biggest reason naive port
scanners are slow. Scanning the top ~1000 ports one at a time at a 1
second timeout could take over 16 minutes PER HOST even if every port
is closed and every connection times out. Since this is I/O-bound
(waiting on the network, not the CPU), a ThreadPoolExecutor lets us
have hundreds of connection attempts in flight simultaneously, cutting
that down to seconds. This is the same reasoning as Stage 1's threaded
ping sweep, applied to ports instead of hosts.

TWO IMPLEMENTATIONS
--------------------
1. scan_ports_nmap()   -- preferred. Wraps nmap via python-nmap, which
   already threads/paralellizes internally and uses SYN scan if we have
   root, connect scan otherwise.
2. scan_ports_socket() -- pure-Python TCP connect scan fallback, used
   only if nmap isn't installed. Threaded manually with
   ThreadPoolExecutor.

LIMITATIONS / EDGE CASES (interview-relevant)
-----------------------------------------------
- Firewalls that DROP packets (vs REJECT with RST) cause a scan to wait
  out the full timeout on every filtered port -- this is why filtered
  ports are the slowest part of any scan, and why timeout tuning is a
  real trade-off: too short = false "closed" readings on slow/distant
  hosts, too long = a full scan takes forever against a well-firewalled
  host.
- A TCP connect scan is a full connection -- some services log every
  connection attempt, so this is more "visible" on the target than a
  SYN scan. Worth knowing which one you're running and why.
- Open != vulnerable. Port scanning only tells you a port is accepting
  connections; it says nothing about the service behind it yet (that's
  Stage 3) or whether it's actually exploitable (Stages 4-5).
- Rate/thread count is a real trade-off: too many concurrent connections
  can look like a SYN flood to an IDS/IPS or even degrade the target's
  own performance -- this is a scan, not a DoS tool, so we cap
  max_workers rather than maximizing raw speed.
- UDP scanning is intentionally NOT implemented here. UDP is
  connectionless, so "no response" is ambiguous (could be open, could be
  filtered) and typically requires protocol-specific probes per port to
  get a meaningful answer -- a legitimately different, slower technique
  that's out of scope for this project.
"""

import ipaddress
import shutil
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List

try:
    import nmap
    _NMAP_LIB_AVAILABLE = True
except ImportError:
    _NMAP_LIB_AVAILABLE = False

# The ~20 ports most commonly worth checking by default -- keeps a scan
# fast while covering the services most likely to matter for a
# vulnerability assessment. Callers can pass their own list/range instead.
COMMON_PORTS = [
    21,    # FTP
    22,    # SSH
    23,    # Telnet
    25,    # SMTP
    53,    # DNS
    80,    # HTTP
    110,   # POP3
    111,   # RPCbind
    135,   # MS RPC
    139,   # NetBIOS
    143,   # IMAP
    443,   # HTTPS
    445,   # SMB
    993,   # IMAPS
    995,   # POP3S
    1723,  # PPTP
    3306,  # MySQL
    3389,  # RDP
    5900,  # VNC
    8080,  # HTTP-alt
]


def _nmap_binary_available() -> bool:
    return shutil.which("nmap") is not None


def scan_ports_nmap(host: str, ports: List[int]) -> List[Dict]:
    """
    Preferred port scan method: wraps nmap. Uses SYN scan (-sS) if nmap
    is running with sufficient privileges to craft raw packets, falls
    back to connect scan (-sT) automatically otherwise -- nmap handles
    that privilege check itself, we don't need to.

    Returns a list of dicts: [{"port": 22, "protocol": "tcp", "state": "open"}, ...]
    """
    port_str = ",".join(str(p) for p in ports)
    scanner = nmap.PortScanner()
    scanner.scan(hosts=host, ports=port_str, arguments="-T4")

    results = []
    if host not in scanner.all_hosts():
        return results

    for proto in scanner[host].all_protocols():
        for port, port_info in scanner[host][proto].items():
            if port_info["state"] == "open":
                results.append({
                    "port": port,
                    "protocol": proto,
                    "state": port_info["state"],
                })
    return sorted(results, key=lambda p: p["port"])


def _check_port(host: str, port: int, timeout: float) -> bool:
    """
    Attempt a full TCP connect to a single port. Returns True if the
    connection succeeds (port open), False otherwise (closed, filtered,
    or timed out -- we don't distinguish between those here, since doing
    so reliably needs raw sockets, which is exactly what we're avoiding
    in the fallback path).
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        return result == 0


def scan_ports_socket(
    host: str,
    ports: List[int],
    max_workers: int = 200,
    timeout: float = 1.0,
) -> List[Dict]:
    """
    Fallback port scan method: pure-Python threaded TCP connect scan,
    used only when the nmap binary isn't installed. See module docstring
    for the connect-scan vs SYN-scan trade-off.
    """
    open_ports = []
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_port = {
            executor.submit(_check_port, host, port, timeout): port
            for port in ports
        }
        for future in as_completed(future_to_port):
            port = future_to_port[future]
            if future.result():
                open_ports.append({
                    "port": port,
                    "protocol": "tcp",
                    "state": "open",
                })
    return sorted(open_ports, key=lambda p: p["port"])


def scan_host(host: str, ports: List[int] = None) -> List[Dict]:
    """
    Public entry point for scanning a single host. Dispatches to the
    nmap backend if available, otherwise the threaded socket fallback.
    """
    ports = ports or COMMON_PORTS

    if _NMAP_LIB_AVAILABLE and _nmap_binary_available():
        try:
            return scan_ports_nmap(host, ports)
        except nmap.PortScannerError as exc:
            print(f"[!] nmap port scan failed ({exc}), falling back to socket scan.")
            return scan_ports_socket(host, ports)
    else:
        return scan_ports_socket(host, ports)


def scan_hosts(hosts: List[str], ports: List[int] = None) -> Dict[str, List[Dict]]:
    """
    Scan multiple hosts (e.g. the output of Stage 1's discover_hosts()).
    Hosts are scanned one at a time, but each host's ports are still
    scanned concurrently internally -- scanning hosts themselves in
    parallel too would multiply total concurrent connections
    (hosts x max_workers), which risks looking like a flood. This keeps
    total concurrency bounded and predictable.
    """
    results = {}
    for host in hosts:
        print(f"[*] Scanning {host} ...")
        results[host] = scan_host(host, ports)
    return results


def parse_port_range(port_spec: str) -> List[int]:
    """
    Parse a user-supplied port spec into a list of ints. Supports:
      - "80"          -> [80]
      - "1-1024"       -> [1, 2, ..., 1024]
      - "22,80,443"     -> [22, 80, 443]
      - "22,80,1000-1010" -> mixed
    """
    ports = set()
    for part in port_spec.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-")
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(part))
    return sorted(ports)


if __name__ == "__main__":
    import sys
    import time

    if len(sys.argv) < 2:
        print("Usage: python port_scanner.py <host> [port_spec]")
        print("  e.g.: python port_scanner.py 192.168.1.10")
        print("  e.g.: python port_scanner.py 192.168.1.10 1-1024")
        print("  e.g.: python port_scanner.py 192.168.1.10 22,80,443")
        sys.exit(1)

    host = sys.argv[1]
    ports = parse_port_range(sys.argv[2]) if len(sys.argv) > 2 else COMMON_PORTS

    print(f"[*] Scanning {host} on {len(ports)} port(s) ...")
    start = time.time()
    open_ports = scan_host(host, ports)
    elapsed = time.time() - start

    print(f"\n[+] Scan complete in {elapsed:.2f}s. {len(open_ports)} open port(s):")
    for entry in open_ports:
        print(f"    {entry['port']}/{entry['protocol']}")