"""Active scan using real tools: Subfinder → DNSX → HTTPX → Naabu → Nmap → Katana → Nuclei.

Enabled only with --use-tools --authorized, because Naabu and Nmap connect to ports,
Katana crawls web pages and Nuclei runs safe checks against the target's hosts.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from .discovery_scan import run_discovery_scan
from .katana import run_katana
from .models import ACTIVE, ScanResult, now_iso
from .naabu import run_naabu
from .nmap_scan import ServiceInfo, run_nmap
from .nuclei import run_nuclei
from .scope import is_in_scope, normalize_target, require_authorization
from .subfinder import DEFAULT_TIMEOUT


def run_active_scan(target: str, authorized: bool, timeout: float = DEFAULT_TIMEOUT) -> ScanResult:
    """Run the discovery workflow, scan top ports with Naabu, identify services with Nmap,
    crawl the live in-scope URLs with Katana, and run safe Nuclei checks on the same URLs.

    Raises ScopeError, AuthorizationError, or a tool error (Subfinder/DNSX/HTTPX/Naabu/Nmap/Katana/Nuclei).
    Authorization is checked before any tool runs.
    """
    target = normalize_target(target)
    require_authorization(ACTIVE, authorized)

    result = run_discovery_scan(target, authorized, timeout=timeout)   # steps 1-3
    result.mode = ACTIVE

    # step 4: Naabu, only on resolved hosts that are in scope
    to_scan = [s.name for s in result.subdomains if s.ips and is_in_scope(s.name, target)]
    if to_scan:
        scan = run_naabu(to_scan, timeout=timeout)
        result.open_ports = scan.open_ports
        if scan.skipped_lines:
            result.warnings.append(f"Skipped {scan.skipped_lines} Naabu output lines that were not valid results.")
        if scan.out_of_scope:
            result.warnings.append(f"Dropped {scan.out_of_scope} Naabu results for hosts that were not requested.")
        if not scan.open_ports:
            result.warnings.append(f"Naabu found no open ports in the top 100 on {len(to_scan)} hosts.")
    else:
        result.warnings.append("Naabu was skipped because no in-scope subdomains resolved.")

    # step 5: Nmap, only on the exact in-scope host:port pairs Naabu found
    ports_to_check = [p for p in result.open_ports if is_in_scope(p.host, target)]
    if ports_to_check:
        nmap = run_nmap(ports_to_check, timeout=timeout)
        _merge_services(result, nmap.services)
        if nmap.dropped:
            result.warnings.append(f"Dropped {nmap.dropped} Nmap results for hosts/ports that were not requested.")
    elif to_scan and not result.open_ports:
        result.warnings.append("Nmap was skipped because Naabu found no open ports.")

    # step 6: Katana, only on live in-scope URLs found by HTTPX
    seed_urls = [h.url for h in result.live_hosts if is_in_scope(urlsplit(h.url).hostname or "", target)]
    if seed_urls:
        crawl = run_katana(seed_urls, timeout=timeout)
        result.endpoints = crawl.endpoints
        if crawl.skipped_lines:
            result.warnings.append(f"Skipped {crawl.skipped_lines} Katana output lines that were not valid results.")
        if crawl.out_of_scope:
            result.warnings.append(f"Dropped {crawl.out_of_scope} Katana endpoints on hosts outside the crawled URLs.")
        if crawl.truncated:
            result.warnings.append(f"Katana found more endpoints than the report limit; {crawl.truncated} were omitted.")
        if not crawl.endpoints:
            result.warnings.append(f"Katana found no endpoints on {len(seed_urls)} live URLs.")
    else:
        result.warnings.append("Katana was skipped because HTTPX found no live in-scope URLs.")

    # step 7: Nuclei safe templates, only on the same live in-scope URLs found by HTTPX
    if seed_urls:
        checks = run_nuclei(seed_urls, timeout=timeout)
        result.findings = checks.findings
        if checks.skipped_lines:
            result.warnings.append(f"Skipped {checks.skipped_lines} Nuclei output lines that were not valid results.")
        if checks.out_of_scope:
            result.warnings.append(f"Dropped {checks.out_of_scope} Nuclei findings on hosts that were not scanned.")
        if checks.truncated:
            result.warnings.append(f"Nuclei found more findings than the report limit; {checks.truncated} were omitted.")
        if not checks.findings:
            result.warnings.append(f"Nuclei safe templates matched nothing on {len(seed_urls)} live URLs. "
                                   "This does not mean the hosts have no issues.")
    else:
        result.warnings.append("Nuclei was skipped because HTTPX found no live in-scope URLs.")
    result.ended_at = now_iso()
    return result


def _merge_services(result: ScanResult, services: list[ServiceInfo]) -> None:
    """Add Nmap's state/service/product/version to the matching Naabu ports."""
    by_key = {(s.host, s.port, s.protocol): s for s in services}
    missing = not_open = 0
    for port in result.open_ports:
        info = by_key.get((port.host, port.port, port.protocol))
        if info is None:
            missing += 1
            continue
        port.state = info.state
        port.service = info.service or port.service
        port.product = info.product
        port.version = info.version
        port.ip = port.ip or info.ip
        port.source = "naabu+nmap"
        if info.state != "open":
            not_open += 1
    if missing:
        result.warnings.append(f"Nmap returned no service information for {missing} of "
                               f"{len(result.open_ports)} ports.")
    if not_open:
        result.warnings.append(f"Nmap reported {not_open} ports found by Naabu as not open (closed/filtered).")
