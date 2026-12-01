"""Passive scan using real tools (currently Subfinder only).

Enabled with --use-tools. Without that flag, scans keep using sample data.
"""

from __future__ import annotations

from .models import PASSIVE, ScanResult, Subdomain, now_iso
from .scope import normalize_target, split_by_scope
from .subfinder import DEFAULT_TIMEOUT, run_subfinder


def run_passive_scan(target: str, timeout: float = DEFAULT_TIMEOUT) -> ScanResult:
    """Run Subfinder, keep only in-scope hosts, and return a ScanResult.

    Raises ScopeError for a bad target and SubfinderError if Subfinder is missing or fails.
    """
    target = normalize_target(target)
    result = ScanResult(target=target, mode=PASSIVE, authorized=False, data_source="tools")

    hosts = run_subfinder(target, timeout=timeout)
    in_scope, out_of_scope = split_by_scope(hosts, target)
    result.subdomains = [Subdomain(name=host, source="subfinder") for host in in_scope]
    result.out_of_scope = out_of_scope
    for host in out_of_scope:
        result.warnings.append(f"Rejected out-of-scope host: {host}")
    if not in_scope:
        result.warnings.append("Subfinder ran successfully but returned no in-scope subdomains.")

    result.ended_at = now_iso()
    return result
