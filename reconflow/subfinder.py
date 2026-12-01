"""Subfinder adapter (passive subdomain discovery).

Subfinder (https://github.com/projectdiscovery/subfinder) is an external tool by
ProjectDiscovery. It queries third-party sources only; it does not send requests
to the target. ReconFlow just runs it and parses its output.
"""

from __future__ import annotations

from . import runner
from .scope import LABEL_RE, normalize_target

TOOL = "subfinder"
DEFAULT_TIMEOUT = 300  # seconds


class SubfinderError(RuntimeError):
    """Raised when Subfinder is missing, fails, or times out."""


def build_command(domain: str) -> list[str]:
    # -silent prints only hostnames, one per line. No resolution or probing flags are used.
    return [TOOL, "-d", domain, "-silent"]


def parse_output(text: str) -> list[str]:
    """Turn Subfinder output into a sorted, de-duplicated list of valid hostnames."""
    hosts = set()
    for line in text.splitlines():
        host = line.strip().lower().rstrip(".")
        if host.startswith("*."):
            host = host[2:]
        if not host or " " in host or host.startswith("["):   # skip blanks and log lines like "[INF] ..."
            continue
        labels = host.split(".")
        if len(labels) >= 2 and all(LABEL_RE.match(label) for label in labels):
            hosts.add(host)
    return sorted(hosts)


def run_subfinder(domain: str, timeout: float = DEFAULT_TIMEOUT) -> list[str]:
    """Run Subfinder for a domain and return its subdomains. Raises SubfinderError on any problem."""
    domain = normalize_target(domain)
    if not runner.is_installed(TOOL):
        raise SubfinderError(
            "Subfinder is not installed or not on PATH. Install it from "
            "https://github.com/projectdiscovery/subfinder, or run without --use-tools for sample data."
        )

    result = runner.run_command(build_command(domain), timeout=timeout)
    if result.timed_out:
        raise SubfinderError(f"Subfinder timed out after {timeout} seconds for {domain}.")
    if result.error:
        raise SubfinderError(result.error)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()[-300:] or "no error output"
        raise SubfinderError(f"Subfinder failed with exit code {result.returncode}: {detail}")
    return parse_output(result.stdout)
