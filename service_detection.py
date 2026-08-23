"""
service_detection.py

Stage 3 of the Network Vulnerability Scanner: given an open port (from
Stage 2), figure out WHAT is actually running on it and which version --
"port 22 is open" isn't useful for a CVE lookup, but "OpenSSH 8.9p1" is.

CORE CONCEPT
------------
Two techniques, again with a clear capability/complexity trade-off:

  - Banner grabbing: many services announce themselves the moment you
    connect, before you send anything. SSH servers send a line like
    "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6" immediately on connect --
    this is part of the SSH protocol handshake itself. FTP, SMTP, POP3,
    and IMAP servers do the same thing with their own greeting banners.
    For services that DON'T speak first (like HTTP -- the server waits
    for a request), we send a minimal protocol-appropriate probe (e.g.
    a HEAD request) and read the response headers instead.
    This is simple, fast, and needs no special tooling, but it's also
    naive: banners can be truncated, disabled, or deliberately altered
    (some admins change the SSH banner specifically to throw off scanners
    like this one), and there's no fallback if the expected probe doesn't
    get a useful reply.

  - nmap -sV: nmap ships a database of thousands of service probes and
    response signatures (nmap-service-probes) built up over 20+ years.
    It doesn't just grab the first banner -- it tries multiple probes
    per port, scores how well each response matches known signatures,
    and can identify version info even for services that don't banner
    at all or actively try to obscure themselves. This is what actual
    pentesting tooling uses in practice, so we lean on it as the
    preferred backend, same pattern as Stages 1-2.

TWO IMPLEMENTATIONS
--------------------
1. detect_services_nmap()   -- preferred. Wraps nmap -sV.
2. detect_services_socket() -- fallback banner grabber, used only if
   nmap isn't installed. Threaded (same I/O-bound reasoning as Stage 2)
   since we may be probing many ports across many hosts.

LIMITATIONS / EDGE CASES (interview-relevant)
-----------------------------------------------
- Banner grabbing is easily spoofed: nothing stops an admin (or an
  intentionally deceptive honeypot) from changing a banner string to
  read "totally not vulnerable software 99.9". Version info from a
  banner should be treated as a strong hint, not ground truth -- this
  is exactly why real pentest reports flag banner-derived findings as
  needing manual verification.
- Our fallback's HTTP probe is deliberately minimal (a single HEAD
  request) -- it won't detect things nmap's -sV would catch via deeper
  probing (e.g. a WAF rewriting/hiding the Server header, or a service
  that only reveals its version on a specific request path).
- TLS-wrapped services (HTTPS, SMTPS, IMAPS) need the socket wrapped in
  SSL/TLS *before* any application-level probe can be sent -- plain-text
  banner grabbing against a TLS port will just hang or fail. We handle
  the common ones (443, 8443) explicitly; anything else TLS-wrapped on
  an unusual port will be missed by the fallback (nmap handles this
  automatically).
- Regex-based parsing of banners into (product, version) is inherently
  brittle -- new/unusual banner formats won't match our patterns and
  will come back with version "unknown", which then simply won't
  produce CVE matches in Stage 4 rather than crashing.
"""

import re
import shutil
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional

try:
    import nmap
    _NMAP_LIB_AVAILABLE = True
except ImportError:
    _NMAP_LIB_AVAILABLE = False

# Ports where the server sends a banner immediately upon TCP connect,
# before the client sends anything -- these just need a recv().
BANNER_FIRST_PORTS = {21, 22, 25, 110, 143}

# Ports that speak HTTP in plaintext -- need a HEAD request sent first.
HTTP_PORTS = {80, 8080, 8000, 8888}

# Ports that speak HTTP wrapped in TLS -- need an SSL handshake, then a
# HEAD request.
HTTPS_PORTS = {443, 8443}

# (port_hint, regex, product_group, version_group) -- used to pull a
# product name + version out of a raw banner string. Order matters:
# more specific patterns first.
_BANNER_PATTERNS = [
    # SSH: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
    (22, re.compile(r"SSH-[\d.]+-(OpenSSH)_([\w.]+)"), 1, 2),
    # FTP: "220 (vsFTPd 3.0.5)"
    (21, re.compile(r"\(?(vsFTPd)\)?\s+([\d.]+)", re.IGNORECASE), 1, 2),
    (21, re.compile(r"(FileZilla Server) ([\d.]+)", re.IGNORECASE), 1, 2),
    # SMTP: "220 mail.example.com ESMTP Postfix"
    (25, re.compile(r"ESMTP\s+(Postfix|Sendmail|Exim)", re.IGNORECASE), 1, None),
    # Generic HTTP Server header: "Apache/2.4.41 (Ubuntu)" or "nginx/1.18.0"
    (80, re.compile(r"Server:\s*([\w.-]+)/([\d.]+)", re.IGNORECASE), 1, 2),
]


def _nmap_binary_available() -> bool:
    return shutil.which("nmap") is not None


def detect_services_nmap(host: str, ports: List[int]) -> List[Dict]:
    """
    Preferred method: nmap -sV against the given ports on this host.
    Returns a list of dicts with standardized keys so downstream stages
    (CVE lookup, reporting) don't need to know which backend ran.
    """
    port_str = ",".join(str(p) for p in ports)
    scanner = nmap.PortScanner()
    scanner.scan(hosts=host, ports=port_str, arguments="-sV -T4")

    results = []
    if host not in scanner.all_hosts():
        return results

    for proto in scanner[host].all_protocols():
        for port, info in scanner[host][proto].items():
            if info["state"] != "open":
                continue
            results.append({
                "port": port,
                "protocol": proto,
                "service": info.get("name") or "unknown",
                "product": info.get("product") or None,
                "version": info.get("version") or None,
                "extra_info": info.get("extrainfo") or None,
                "banner": None,  # nmap doesn't give us the raw banner text
            })
    return sorted(results, key=lambda r: r["port"])


def _parse_banner(port: int, banner: str) -> Dict[str, Optional[str]]:
    """
    Try each regex pattern against a raw banner and return whatever
    product/version we can extract. Falls back to "unknown" fields if
    nothing matches -- this is intentionally lossy rather than guessing.
    """
    for _, pattern, product_group, version_group in _BANNER_PATTERNS:
        match = pattern.search(banner)
        if match:
            product = match.group(product_group) if product_group else None
            version = match.group(version_group) if version_group else None
            return {"product": product, "version": version}
    return {"product": None, "version": None}


def _grab_banner_first(host: str, port: int, timeout: float) -> Optional[str]:
    """For services that greet the client first (SSH, FTP, SMTP, ...)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((host, port))
            data = sock.recv(1024)
            return data.decode(errors="replace").strip()
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None


def _grab_http_banner(host: str, port: int, timeout: float, use_tls: bool = False) -> Optional[str]:
    """For HTTP(S) services: send a HEAD request, return the raw response headers."""
    try:
        raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw_sock.settimeout(timeout)
        raw_sock.connect((host, port))

        if use_tls:
            # NOTE: certificate verification is deliberately disabled here.
            # We're probing for a banner, not validating trust -- and many
            # internal/lab targets use self-signed certs. This would be
            # inappropriate for anything that actually relies on the
            # connection being trustworthy.
            context = ssl._create_unverified_context()
            sock = context.wrap_socket(raw_sock, server_hostname=host)
        else:
            sock = raw_sock

        request = f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n"
        sock.send(request.encode())
        data = sock.recv(2048)
        sock.close()
        return data.decode(errors="replace")
    except (socket.timeout, ConnectionRefusedError, ssl.SSLError, OSError):
        return None


def detect_service_socket(host: str, port: int, timeout: float = 2.0) -> Dict:
    """
    Fallback method for a single port: grab a banner using the
    appropriate strategy for that port, then try to parse product/version
    out of it.
    """
    banner = None
    if port in HTTPS_PORTS:
        banner = _grab_http_banner(host, port, timeout, use_tls=True)
    elif port in HTTP_PORTS:
        banner = _grab_http_banner(host, port, timeout, use_tls=False)
    elif port in BANNER_FIRST_PORTS:
        banner = _grab_banner_first(host, port, timeout)
    else:
        # Unknown port type: try passive banner grab first (many
        # non-standard services still greet first), it costs us nothing.
        banner = _grab_banner_first(host, port, timeout)

    parsed = _parse_banner(port, banner) if banner else {"product": None, "version": None}

    return {
        "port": port,
        "protocol": "tcp",
        "service": "unknown",
        "product": parsed["product"],
        "version": parsed["version"],
        "extra_info": None,
        "banner": banner,
    }


def detect_services_socket(host: str, ports: List[int], max_workers: int = 50) -> List[Dict]:
    """
    Threaded fallback across multiple ports on one host. Lower default
    max_workers than Stage 2's port scan since each probe here does more
    work (send + recv, sometimes a TLS handshake) rather than a quick
    connect/disconnect.
    """
    results = []
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_port = {
            executor.submit(detect_service_socket, host, port): port
            for port in ports
        }
        for future in as_completed(future_to_port):
            results.append(future.result())
    return sorted(results, key=lambda r: r["port"])


def detect_services(host: str, ports: List[int]) -> List[Dict]:
    """
    Public entry point for Stage 3. `ports` should be the list of open
    ports found in Stage 2 for this host (no point probing closed ports).
    """
    if not ports:
        return []

    if _NMAP_LIB_AVAILABLE and _nmap_binary_available():
        try:
            return detect_services_nmap(host, ports)
        except nmap.PortScannerError as exc:
            print(f"[!] nmap -sV failed ({exc}), falling back to banner grabbing.")
            return detect_services_socket(host, ports)
    else:
        return detect_services_socket(host, ports)


if __name__ == "__main__":
    import sys
    import time

    if len(sys.argv) < 3:
        print("Usage: python service_detection.py <host> <port1,port2,...>")
        print("  e.g.: python service_detection.py 192.168.1.10 22,80,443")
        sys.exit(1)

    host = sys.argv[1]
    ports = [int(p) for p in sys.argv[2].split(",")]

    print(f"[*] Detecting services on {host} for ports {ports} ...")
    start = time.time()
    services = detect_services(host, ports)
    elapsed = time.time() - start

    print(f"\n[+] Detection complete in {elapsed:.2f}s.")
    for entry in services:
        product = entry["product"] or "unknown"
        version = entry["version"] or "unknown"
        print(f"    {entry['port']}/{entry['protocol']}  service={entry['service']}  "
              f"product={product}  version={version}")
        if entry["banner"]:
            print(f"        banner: {entry['banner'][:80]!r}")