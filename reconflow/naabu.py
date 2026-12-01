"""Naabu adapter (port discovery).

Naabu (https://github.com/projectdiscovery/naabu) is an external tool by ProjectDiscovery.
It connects to ports on the given hosts, so it is only used in active mode with
--use-tools --authorized. ReconFlow just runs it and parses its JSON output.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field

from . import runner
from .models import OpenPort

TOOL = "naabu"
DEFAULT_TIMEOUT = 300  # seconds for the whole Naabu run

# Flags confirmed against `naabu -h` (v2.7.0). Conservative settings:
#   -s c       TCP connect scan (no raw packets, no root needed)
#   -tp 100    top 100 ports only
#   -rate 100  at most 100 packets/second (default is 1000)
#   -c 10      10 worker threads, 1 retry, 2 s timeout per port
#   -ec        CDN/WAF hosts: only ports 80 and 443
COMMAND = [
    TOOL, "-silent", "-json", "-nc", "-duc",
    "-s", "c", "-tp", "100", "-rate", "100", "-c", "10", "-retries", "1", "-timeout", "2s", "-ec",
]


class NaabuError(RuntimeError):
    """Raised when Naabu is missing, fails, times out, or returns unusable output."""


@dataclass
class NaabuResult:
    open_ports: list[OpenPort] = field(default_factory=list)
    skipped_lines: int = 0       # output lines that were not valid Naabu JSON
    out_of_scope: int = 0        # results for hosts we did not ask about (dropped)


def build_command() -> list[str]:
    # Hosts are passed on standard input, one per line.
    return list(COMMAND)


def _port_number(value) -> int | None:
    """Naabu reports the port as a number; accept {"port": n} objects too."""
    if isinstance(value, dict):
        value = value.get("port", value.get("Port"))
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if 1 <= number <= 65535 else None


def _service_name(value) -> str:
    if isinstance(value, dict):
        value = value.get("name", "")
    return str(value or "").strip()


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def parse_output(text: str, allowed_hosts: set[str] | None = None) -> NaabuResult:
    """Turn Naabu JSON-lines output into de-duplicated OpenPort objects.

    One entry per (host, port, protocol). Results for hosts outside allowed_hosts are
    dropped and counted. Invalid lines are counted in skipped_lines.
    """
    result = NaabuResult()
    seen: dict[tuple[str, int, str], OpenPort] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except ValueError:
            result.skipped_lines += 1
            continue
        if not isinstance(record, dict):
            result.skipped_lines += 1
            continue

        host = str(record.get("host") or "").strip().lower().rstrip(".")
        ip = str(record.get("ip") or "").strip()
        port = _port_number(record.get("port"))
        if not host or port is None:
            result.skipped_lines += 1
            continue
        if allowed_hosts is not None and host not in allowed_hosts:
            result.out_of_scope += 1
            continue

        protocol = str(record.get("protocol") or "tcp").strip().lower()
        key = (host, port, protocol)
        if key in seen:
            # Same port seen again (e.g. via another IP): keep the first, fill in a missing IP.
            if not seen[key].ip and _valid_ip(ip):
                seen[key].ip = ip
            continue
        seen[key] = OpenPort(host=host, port=port, protocol=protocol,
                             service=_service_name(record.get("service")),
                             source="naabu", ip=ip if _valid_ip(ip) else "")
    result.open_ports = [seen[key] for key in sorted(seen)]
    return result


def run_naabu(hosts: list[str], timeout: float = DEFAULT_TIMEOUT) -> NaabuResult:
    """Scan the top ports of the given hosts with Naabu. Raises NaabuError on any problem."""
    unique_hosts = sorted({h.strip().lower().rstrip(".") for h in hosts if h.strip()})
    if not unique_hosts:
        return NaabuResult()
    if not runner.is_installed(TOOL):
        raise NaabuError(
            "Naabu is not installed or not on PATH. Install it from "
            "https://github.com/projectdiscovery/naabu, or run without --use-tools for sample data."
        )

    result = runner.run_command(build_command(), timeout=timeout, input_text="\n".join(unique_hosts) + "\n")
    if result.timed_out:
        raise NaabuError(f"Naabu timed out after {timeout} seconds while scanning {len(unique_hosts)} hosts.")
    if result.error:
        raise NaabuError(result.error)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()[-300:] or "no error output"
        raise NaabuError(f"Naabu failed with exit code {result.returncode}: {detail}")

    parsed = parse_output(result.stdout, allowed_hosts=set(unique_hosts))
    has_output = any(line.strip() for line in result.stdout.splitlines())
    if has_output and parsed.skipped_lines and not parsed.open_ports and not parsed.out_of_scope:
        raise NaabuError("Naabu output could not be parsed as JSON results.")
    return parsed
