"""Discovery scan using real tools: Subfinder → DNSX → HTTPX.

Enabled with --use-tools and requires --authorized, because DNSX sends DNS queries and
HTTPX sends HTTP requests to the target's hosts.
"""

from __future__ import annotations

from .dnsx import run_dnsx
from .httpx_probe import run_httpx
from .models import DISCOVERY, ScanResult, now_iso
from .passive_scan import run_passive_scan
from .scope import is_in_scope, normalize_target, require_authorization
from .subfinder import DEFAULT_TIMEOUT


def run_discovery_scan(target: str, authorized: bool, timeout: float = DEFAULT_TIMEOUT) -> ScanResult:
    """Find subdomains with Subfinder, resolve them with DNSX, then probe them with HTTPX.

    Raises ScopeError, AuthorizationError, SubfinderError, DnsxError or HttpxError.
    Authorization is checked before any tool runs.
    """
    target = normalize_target(target)
    require_authorization(DISCOVERY, authorized)

    result = run_passive_scan(target, timeout=timeout)       # step 1: Subfinder (+ scope filter)
    result.mode = DISCOVERY
    result.authorized = True

    if result.subdomains:                                     # step 2: DNSX
        resolved = run_dnsx([s.name for s in result.subdomains], timeout=timeout)
        for sub in result.subdomains:
            sub.ips = resolved.get(sub.name, [])
            if sub.ips:
                sub.source = "subfinder+dnsx"
        unresolved = sum(1 for s in result.subdomains if not s.ips)
        if unresolved:
            result.warnings.append(f"DNSX could not resolve {unresolved} of {len(result.subdomains)} subdomains.")
    else:
        result.warnings.append("DNSX was skipped because Subfinder returned no in-scope subdomains.")

    # step 3: HTTPX, only on resolved hosts that are in scope
    to_probe = [s.name for s in result.subdomains if s.ips and is_in_scope(s.name, target)]
    if to_probe:
        probe = run_httpx(to_probe, timeout=timeout)
        result.live_hosts = probe.live_hosts
        if probe.skipped_lines:
            result.warnings.append(f"Skipped {probe.skipped_lines} HTTPX output lines that were not valid results.")
        if not probe.live_hosts:
            result.warnings.append(f"HTTPX found no live HTTP/HTTPS services on {len(to_probe)} resolved hosts.")
    elif result.subdomains:
        result.warnings.append("HTTPX was skipped because no subdomains resolved.")

    result.ended_at = now_iso()
    return result
