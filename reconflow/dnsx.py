"""DNSX adapter (DNS resolution of discovered subdomains).

DNSX (https://github.com/projectdiscovery/dnsx) is an external tool by ProjectDiscovery.
It sends DNS queries for the given hosts, so it is only used in discovery mode with
--authorized. ReconFlow just runs it and parses its output.
"""

from __future__ import annotations

import ipaddress
import json

from . import runner

TOOL = "dnsx"
DEFAULT_TIMEOUT = 300  # seconds

# Conservative limits: 25 threads, at most 100 DNS queries per second, 2 attempts per host.
COMMAND = [TOOL, "-silent", "-json", "-a", "-aaaa", "-t", "25", "-rl", "100", "-retry", "2"]


class DnsxError(RuntimeError):
    """Raised when DNSX is missing, fails, or times out."""


def build_command() -> list[str]:
    # Hosts are passed on standard input, one per line.
    return list(COMMAND)


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def parse_output(text: str) -> dict[str, list[str]]:
    """Turn DNSX JSON-lines output into {host: [sorted unique IPs]}.

    Lines that are not valid JSON, and hosts without any A/AAAA answer, are skipped.
    """
    resolved: dict[str, set[str]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if not isinstance(record, dict):
            continue
        host = str(record.get("host", "")).strip().lower().rstrip(".")
        ips = [str(ip).strip() for ip in (record.get("a") or []) + (record.get("aaaa") or [])]
        ips = [ip for ip in ips if _valid_ip(ip)]
        if host and ips:
            resolved.setdefault(host, set()).update(ips)
    return {host: sorted(ips) for host, ips in sorted(resolved.items())}


def run_dnsx(hosts: list[str], timeout: float = DEFAULT_TIMEOUT) -> dict[str, list[str]]:
    """Resolve hosts with DNSX. Returns {host: [IPs]}. Raises DnsxError on any problem."""
    unique_hosts = sorted({h.strip().lower().rstrip(".") for h in hosts if h.strip()})
    if not unique_hosts:
        return {}
    if not runner.is_installed(TOOL):
        raise DnsxError(
            "DNSX is not installed or not on PATH. Install it from "
            "https://github.com/projectdiscovery/dnsx, or run without --use-tools for sample data."
        )

    result = runner.run_command(build_command(), timeout=timeout, input_text="\n".join(unique_hosts) + "\n")
    if result.timed_out:
        raise DnsxError(f"DNSX timed out after {timeout} seconds while resolving {len(unique_hosts)} hosts.")
    if result.error:
        raise DnsxError(result.error)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()[-300:] or "no error output"
        raise DnsxError(f"DNSX failed with exit code {result.returncode}: {detail}")

    # Only keep answers for hosts we actually asked about.
    allowed = set(unique_hosts)
    return {host: ips for host, ips in parse_output(result.stdout).items() if host in allowed}
