"""
cve_lookup.py

Stage 4 of the Network Vulnerability Scanner: take a (product, version)
pair identified in Stage 3 (e.g. "OpenSSH", "8.9p1") and find known CVEs
associated with it, using the NVD (National Vulnerability Database) REST
API.

CORE CONCEPT
------------
The "correct" way to look up vulnerabilities for a piece of software is
via CPE (Common Platform Enumeration) -- a standardized identifier like
`cpe:2.3:a:openbsd:openssh:8.9:*:*:*:*:*:*:*` that uniquely names a
vendor+product+version. NVD's `cveMatch` / CPE-based endpoints are
precise, but building a correct CPE string requires a vendor/product
name dictionary (e.g. knowing "OpenSSH" maps to vendor "openbsd") that
we don't have here.

Instead, this module uses the NVD API's `keywordSearch` parameter, which
does a full-text search over CVE descriptions. This is a deliberate
trade-off:
  - Simpler: no CPE dictionary needed, works for any product name.
  - Less precise: it's a text search, not a structured match. Searching
    "Apache 2.4.41" can surface CVEs that merely MENTION 2.4.41 in
    unrelated context, or miss CVEs that describe the same version
    differently. This is why every CVE finding in the final report
    should be treated as "worth investigating," not "confirmed" --
    exactly what a human pentester does with a scanner's raw output
    before it goes in a real report.

RATE LIMITING (important, not optional)
-----------------------------------------
NVD enforces strict rate limits: 5 requests per rolling 30-second window
WITHOUT an API key, or 50 requests per 30 seconds WITH a free API key
(request one at https://nvd.nist.gov/developers/request-an-api-key).
Exceeding this gets you a 403/429 and temporarily blocked. This module:
  - Enforces a minimum delay between requests (6s without a key, 0.6s
    with one) BEFORE making each call, not just reactively after a 429.
  - Retries with exponential backoff if a 429/5xx does happen anyway.
  - Caches results to a local JSON file, keyed by search query, so
    re-running the scanner against the same services (very common during
    development/testing) doesn't burn through the rate limit for
    identical queries.
This matters for more than just being polite -- with 6+ second delays
per unique service, scanning a host with a dozen open services can
legitimately take a couple of minutes. That's a real, worth-mentioning
trade-off of using a free public API vs. a local CVE mirror.

LIMITATIONS / EDGE CASES (interview-relevant)
-----------------------------------------------
- Keyword search != structured version matching. False positives and
  false negatives are both possible; this stage produces LEADS, and
  Stage 5's severity ranking + the final report should be read as "worth
  investigating," not gospel.
- Services with no detected version (Stage 3 returned "unknown") are
  skipped entirely -- searching by product name alone would return every
  CVE ever filed against that product across all versions, which is
  noise, not signal.
- The NVD API can itself be rate-limited/degraded/down; this module
  fails soft (returns an empty CVE list with a warning printed) rather
  than crashing the whole scan over one lookup failure.
- A local CVE database mirror (NVD publishes bulk JSON feeds) would
  eliminate rate limiting entirely and is the standard production
  alternative for scanners that need to run at scale -- out of scope
  here, but worth naming as the natural next step if this were a real
  product rather than a portfolio project.
"""

import json
import os
import time
from pathlib import Path
from typing import Dict, List, Optional

import requests

NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_PATH = Path(__file__).parent / "reports" / "cve_cache.json"

# Rate limit handling: NVD allows 5 req/30s unauthenticated, 50 req/30s
# with an API key. We space requests out proactively rather than only
# reacting to 429s after the fact.
_API_KEY = os.environ.get("NVD_API_KEY")
_MIN_DELAY_SECONDS = 0.65 if _API_KEY else 6.5
_MAX_RETRIES = 3

_last_request_time = 0.0


def _load_cache() -> Dict:
    if CACHE_PATH.exists():
        try:
            return json.loads(CACHE_PATH.read_text())
        except (json.JSONDecodeError, OSError):
            return {}
    return {}


def _save_cache(cache: Dict) -> None:
    CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
    CACHE_PATH.write_text(json.dumps(cache, indent=2))


def _respect_rate_limit() -> None:
    """Block just long enough to keep us under NVD's request rate."""
    global _last_request_time
    elapsed = time.time() - _last_request_time
    if elapsed < _MIN_DELAY_SECONDS:
        time.sleep(_MIN_DELAY_SECONDS - elapsed)
    _last_request_time = time.time()


def _extract_cvss(cve_obj: Dict) -> Dict[str, Optional[object]]:
    """
    NVD's response can carry CVSS v2, v3.0, and/or v3.1 metrics
    simultaneously. We prefer the newest available: v3.1 > v3.0 > v2,
    since later CVSS versions are more accurate/expressive. Falls back
    gracefully -- some very old CVEs only have v2 scores, and some very
    new/unscored CVEs (state "Received", not yet analyzed) may have none.
    """
    metrics = cve_obj.get("metrics", {})

    for key, version_label in (
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ):
        entries = metrics.get(key)
        if entries:
            data = entries[0]["cvssData"]
            severity = data.get("baseSeverity") or entries[0].get("baseSeverity")
            return {
                "cvss_version": version_label,
                "cvss_score": data.get("baseScore"),
                "cvss_severity": severity,
            }

    return {"cvss_version": None, "cvss_score": None, "cvss_severity": None}


def _parse_nvd_response(data: Dict) -> List[Dict]:
    """Convert NVD's raw JSON response into our standardized CVE dict shape."""
    findings = []
    for item in data.get("vulnerabilities", []):
        cve_obj = item.get("cve", {})
        cve_id = cve_obj.get("id")
        if not cve_id:
            continue

        descriptions = cve_obj.get("descriptions", [])
        description_en = next(
            (d["value"] for d in descriptions if d.get("lang") == "en"),
            "No description available.",
        )

        cvss = _extract_cvss(cve_obj)
        references = [ref["url"] for ref in cve_obj.get("references", [])][:3]

        findings.append({
            "cve_id": cve_id,
            "description": description_en,
            "published": cve_obj.get("published"),
            "references": references,
            **cvss,
        })
    return findings


def query_nvd(keyword: str, results_limit: int = 10) -> List[Dict]:
    """
    Query the NVD API's keywordSearch for a given search string, with
    caching, rate limiting, and retry-with-backoff on transient failures.
    """
    cache = _load_cache()
    if keyword in cache:
        return cache[keyword]

    params = {
        "keywordSearch": keyword,
        "resultsPerPage": results_limit,
    }
    headers = {"apiKey": _API_KEY} if _API_KEY else {}

    for attempt in range(1, _MAX_RETRIES + 1):
        _respect_rate_limit()
        try:
            response = requests.get(
                NVD_API_BASE, params=params, headers=headers, timeout=15
            )
        except requests.RequestException as exc:
            print(f"[!] NVD request failed ({exc}), attempt {attempt}/{_MAX_RETRIES}")
            time.sleep(2 ** attempt)
            continue

        if response.status_code == 200:
            findings = _parse_nvd_response(response.json())
            cache[keyword] = findings
            _save_cache(cache)
            return findings

        if response.status_code in (403, 429):
            wait = 2 ** attempt * 5
            print(f"[!] NVD rate-limited us (HTTP {response.status_code}), "
                  f"backing off {wait}s (attempt {attempt}/{_MAX_RETRIES})")
            time.sleep(wait)
            continue

        # Other errors (500, 404, malformed request, etc.) -- fail soft.
        print(f"[!] NVD returned HTTP {response.status_code} for query "
              f"'{keyword}': {response.text[:200]}")
        return []

    print(f"[!] Giving up on NVD query '{keyword}' after {_MAX_RETRIES} attempts.")
    return []


def build_search_query(product: Optional[str], version: Optional[str]) -> Optional[str]:
    """Build the keyword search string from a Stage 3 service entry's product/version."""
    if not product or not version:
        return None
    return f"{product} {version}".strip()


def lookup_cves_for_service(service: Dict) -> Dict:
    """
    Enriches a single Stage 3 service dict with a "cves" key. Returns a
    new dict rather than mutating the input, to keep the pipeline stages
    side-effect-free and easy to test independently.
    """
    query = build_search_query(service.get("product"), service.get("version"))
    enriched = dict(service)

    if not query:
        enriched["cves"] = []
        enriched["cve_lookup_skipped_reason"] = "no product/version detected"
        return enriched

    print(f"[*] Looking up CVEs for '{query}' ...")
    enriched["cves"] = query_nvd(query)
    return enriched


def lookup_cves_for_services(services: List[Dict]) -> List[Dict]:
    """
    Runs Stage 4 across all services detected for a host in Stage 3.
    Deliberately sequential (not threaded) -- unlike Stages 1-3, this is
    rate-limited by a strict external API, so parallelizing would just
    mean more threads all blocking on the same rate limiter for no
    speed benefit.
    """
    return [lookup_cves_for_service(service) for service in services]


if __name__ == "__main__":
    import sys

    if len(sys.argv) != 3:
        print("Usage: python cve_lookup.py <product> <version>")
        print('  e.g.: python cve_lookup.py OpenSSH 7.2')
        sys.exit(1)

    product, version = sys.argv[1], sys.argv[2]
    query = build_search_query(product, version)
    print(f"[*] Querying NVD for: {query}")

    results = query_nvd(query)
    if not results:
        print("No CVEs found (or lookup failed -- see warnings above).")
    else:
        print(f"\n[+] Found {len(results)} CVE(s):")
        for cve in results:
            score = cve["cvss_score"] if cve["cvss_score"] is not None else "N/A"
            severity = cve["cvss_severity"] or "N/A"
            print(f"\n  {cve['cve_id']}  (CVSS {score} / {severity})")
            print(f"    {cve['description'][:200]}")