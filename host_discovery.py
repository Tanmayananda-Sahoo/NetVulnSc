"""
host_discovery.py

Stage 1 of the Network Vulnerability Scanner: find which hosts in a
target range are actually alive before we waste time port-scanning
dead IP space in later stages.

CORE CONCEPT
------------
"Host discovery" (nmap calls it a "ping scan", -sn) is not just ICMP ping.
There are a few underlying techniques, each with different trade-offs:

  - ARP scan: on your own local Layer 2 subnet (e.g. you're on
    192.168.1.0/24 and scanning it), the fastest and most reliable method
    is broadcasting "who has 192.168.1.37?" ARP requests. Every live host
    MUST reply to ARP to function on the network at all, so this can't be
    firewalled off the way ICMP can. Downside: only works on the local
    subnet, not across a router.

  - ICMP echo (classic ping): works across routed networks, but many
    hosts / firewalls silently drop ICMP echo requests (Windows Defender
    Firewall blocks inbound ICMP by default). This causes FALSE NEGATIVES
    -- a live host that just doesn't answer pings looks "dead" to us.

  - TCP-based discovery (SYN or ACK to common ports like 80/443/22):
    used as a fallback when ICMP is blocked, since many firewalls allow
    specific TCP ports through even when they drop ICMP.

nmap's -sn mode automatically picks ARP when you're on the local subnet
and falls back to a combination of ICMP + TCP probes otherwise, which is
why we lean on nmap as the primary method rather than reinventing this
logic ourselves.

TWO IMPLEMENTATIONS
--------------------
1. discover_hosts_nmap()     -- preferred. Wraps `nmap -sn` via python-nmap.
2. discover_hosts_fallback() -- used only if the nmap binary isn't
   installed. Shells out to the OS's own `ping` command (not raw ICMP
   sockets) so it works without root / CAP_NET_RAW, threaded so a /24
   doesn't take 4+ minutes run sequentially.

LIMITATIONS / EDGE CASES (interview-relevant)
-----------------------------------------------
- Without root privileges, nmap's ARP scan is unavailable and it silently
  degrades to a slower ICMP/TCP-based method -- results can differ
  depending on whether you run this as root/sudo or not. This is worth
  calling out explicitly rather than hiding it.
- A host that blocks both ICMP and the probed TCP ports will be invisible
  to discovery entirely and never reach later stages -- a real false
  negative, not a bug. This is a known limitation of "-sn" style scanning,
  which is why some scanners offer a "treat every IP as live, skip
  discovery" mode for hardened environments.
- Ping sweeps are noisy: a flood of ARP/ICMP traffic in a short window is
  exactly the kind of signature an IDS/IPS is tuned to catch. Fine on
  hardware you own; don't run this against anything you don't have
  explicit authorization to scan.
- CIDR blocks can be large (a /16 is 65,536 addresses) -- always validate
  the range size before scanning to avoid accidentally DoS-ing your own
  network or taking hours.
"""

import ipaddress
import platform
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List

try:
    import nmap
    _NMAP_LIB_AVAILABLE = True
except ImportError:
    _NMAP_LIB_AVAILABLE = False

MAX_HOSTS_WARNING_THRESHOLD = 1024  # warn (don't block) above this size


def _nmap_binary_available() -> bool:
    """Check the actual nmap executable is on PATH, not just the Python wrapper."""
    return shutil.which("nmap") is not None


def _validate_range_size(target: str) -> None:
    """
    Sanity-check the target isn't absurdly large before we scan it.
    Doesn't block -- just gives the caller a heads up, since a giant
    range is more often a typo (e.g. /8 instead of /28) than intentional.
    """
    try:
        network = ipaddress.ip_network(target, strict=False)
        if network.num_addresses > MAX_HOSTS_WARNING_THRESHOLD:
            print(
                f"[!] Warning: {target} contains {network.num_addresses} "
                f"addresses. This may take a while and generate a lot of "
                f"network traffic. Double-check this is intentional."
            )
    except ValueError:
        # Not a valid network (could be a single IP or a nmap-style
        # hyphen range like 192.168.1.1-50) -- nothing to validate here.
        pass


def discover_hosts_nmap(target: str) -> List[str]:
    """
    Preferred discovery method: nmap -sn (ping scan, no port scan).

    `target` accepts anything nmap itself accepts: a single IP
    ("192.168.1.10"), CIDR ("192.168.1.0/24"), or a hyphen range
    ("192.168.1.1-50").

    Returns a list of live IP addresses (strings).
    """
    _validate_range_size(target)

    scanner = nmap.PortScanner()
    # -sn = "no port scan", i.e. host discovery only. This is the same
    # flag nmap itself documents as the modern replacement for the old
    # -sP option.
    scanner.scan(hosts=target, arguments="-sn")

    live_hosts = [
        host for host in scanner.all_hosts()
        if scanner[host].state() == "up"
    ]
    return sorted(live_hosts, key=lambda ip: ipaddress.ip_address(ip))


def _ping_once(ip: str, timeout_seconds: int = 1) -> bool:
    """
    Ping a single host using the OS's own ping utility (not a raw socket).
    This is deliberately less "elegant" than crafting raw ICMP packets,
    but it means the fallback path works without root/CAP_NET_RAW on
    Linux, and without admin on Windows.
    """
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", str(timeout_seconds * 1000), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(timeout_seconds), ip]

    try:
        result = subprocess.run(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout_seconds + 1,
        )
        return result.returncode == 0
    except subprocess.TimeoutExpired:
        return False
    except FileNotFoundError:
        # `ping` itself isn't installed (happens on minimal/container
        # systems). Nothing sensible to do per-host here -- surface it
        # once at the call site instead of failing silently per IP.
        raise RuntimeError(
            "'ping' command not found on this system. Install it "
            "(e.g. `apt install iputils-ping`) or install nmap instead."
        )


def discover_hosts_fallback(target: str, max_workers: int = 100) -> List[str]:
    """
    Fallback discovery method used only when the nmap binary is not
    installed. Expands `target` into individual IPs and pings each one
    concurrently with a thread pool.

    NOTE: This is ICMP-only, so it inherits ICMP's false-negative problem
    (hosts that block ping will be reported as down even if they're not).
    It also can't do ARP scanning, so on a local subnet it will generally
    find fewer hosts than the nmap path would.
    """
    _validate_range_size(target)
    network = ipaddress.ip_network(target, strict=False)
    candidate_ips = [str(ip) for ip in network.hosts()] or [str(network.network_address)]

    live_hosts = []
    # ThreadPoolExecutor here because this is an I/O-bound workload
    # (waiting on network responses), not CPU-bound -- threads are the
    # right tool; a process pool would just add overhead.
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_ip = {executor.submit(_ping_once, ip): ip for ip in candidate_ips}
        for future in as_completed(future_to_ip):
            ip = future_to_ip[future]
            if future.result():
                live_hosts.append(ip)

    return sorted(live_hosts, key=lambda ip: ipaddress.ip_address(ip))


def discover_hosts(target: str) -> List[str]:
    """
    Public entry point for Stage 1. Tries the nmap-based method first
    (more accurate, ARP-capable) and transparently falls back to the
    pure-Python ping sweep if nmap isn't available on this system.
    """
    if _NMAP_LIB_AVAILABLE and _nmap_binary_available():
        try:
            return discover_hosts_nmap(target)
        except nmap.PortScannerError as exc:
            print(f"[!] nmap scan failed ({exc}), falling back to ping sweep.")
            return discover_hosts_fallback(target)
    else:
        print("[!] nmap not found on this system, using fallback ping sweep. "
              "Install nmap for faster/more accurate discovery (ARP scanning).")
        return discover_hosts_fallback(target)


if __name__ == "__main__":
    import sys
    import time

    if len(sys.argv) != 2:
        print("Usage: python host_discovery.py <target>")
        print("  e.g.: python host_discovery.py 192.168.1.0/24")
        print("  e.g.: python host_discovery.py 127.0.0.1")
        sys.exit(1)

    target = sys.argv[1]
    print(f"[*] Starting host discovery on {target} ...")
    start = time.time()
    hosts = discover_hosts(target)
    elapsed = time.time() - start

    print(f"\n[+] Discovery complete in {elapsed:.2f}s. {len(hosts)} host(s) up:")
    for host in hosts:
        print(f"    {host}")