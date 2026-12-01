"""HTTPX adapter (live HTTP/HTTPS host detection).

HTTPX (https://github.com/projectdiscovery/httpx) is an external tool by ProjectDiscovery.
It sends HTTP requests to the given hosts, so it is only used in discovery mode with
--authorized. ReconFlow just runs it and parses its JSON output.

(This module is named httpx_probe.py so it can never shadow the Python "httpx" library.)
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from . import runner
from .models import LiveHost

TOOL = "httpx"
DEFAULT_TIMEOUT = 300  # seconds for the whole HTTPX run

# Flags confirmed against `httpx -h` (v1.12.0). Redirects are recorded, not followed.
# Limits: 25 threads, at most 50 requests/second, 10 s per request, 1 retry.
COMMAND = [
    TOOL, "-silent", "-json", "-nc", "-duc",
    "-sc", "-title", "-td", "-server", "-cl", "-location",
    "-t", "25", "-rl", "50", "-timeout", "10", "-retries", "1",
]

NOT_PD_HINT = "Make sure 'httpx' on PATH is ProjectDiscovery's HTTPX, not the Python httpx client."


class HttpxError(RuntimeError):
    """Raised when HTTPX is missing, fails, times out, or returns unusable output."""


@dataclass
class HttpxResult:
    live_hosts: list[LiveHost] = field(default_factory=list)
    skipped_lines: int = 0      # output lines that were not valid HTTPX JSON


def build_command() -> list[str]:
    # Hosts are passed on standard input, one per line.
    return list(COMMAND)


def _to_int(value) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def parse_output(text: str, allowed_hosts: set[str] | None = None) -> HttpxResult:
    """Turn HTTPX JSON-lines output into de-duplicated LiveHost objects.

    - Failed probes are ignored.
    - Results for hosts outside allowed_hosts (if given) are dropped.
    - Duplicate URLs are kept once. Invalid lines are counted in skipped_lines.
    """
    result = HttpxResult()
    seen: dict[str, LiveHost] = {}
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
        if record.get("failed"):
            continue

        url = str(record.get("url") or "").strip()
        parts = urlsplit(url)
        status = _to_int(record.get("status_code"))
        if parts.scheme not in ("http", "https") or not parts.hostname or status is None:
            result.skipped_lines += 1
            continue
        host = parts.hostname.lower().rstrip(".")
        if allowed_hosts is not None and host not in allowed_hosts:
            continue

        key = url.lower().rstrip("/")
        if key in seen:
            continue
        tech = record.get("tech") or []
        seen[key] = LiveHost(
            url=url.rstrip("/"),
            status_code=status,
            title=str(record.get("title") or "").strip(),
            server=str(record.get("webserver") or "").strip(),
            technologies=sorted({str(t).strip() for t in tech if str(t).strip()}) if isinstance(tech, list) else [],
            source="httpx",
            content_length=_to_int(record.get("content_length")),
            location=str(record.get("location") or "").strip(),
        )
    result.live_hosts = [seen[key] for key in sorted(seen)]
    return result


def run_httpx(hosts: list[str], timeout: float = DEFAULT_TIMEOUT) -> HttpxResult:
    """Probe hosts with HTTPX. Raises HttpxError on any problem."""
    unique_hosts = sorted({h.strip().lower().rstrip(".") for h in hosts if h.strip()})
    if not unique_hosts:
        return HttpxResult()
    if not runner.is_installed(TOOL):
        raise HttpxError(
            "HTTPX is not installed or not on PATH. Install it from "
            "https://github.com/projectdiscovery/httpx, or run without --use-tools for sample data."
        )

    result = runner.run_command(build_command(), timeout=timeout, input_text="\n".join(unique_hosts) + "\n")
    if result.timed_out:
        raise HttpxError(f"HTTPX timed out after {timeout} seconds while probing {len(unique_hosts)} hosts.")
    if result.error:
        raise HttpxError(result.error)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()[-300:] or "no error output"
        raise HttpxError(f"HTTPX failed with exit code {result.returncode}: {detail}. {NOT_PD_HINT}")

    parsed = parse_output(result.stdout, allowed_hosts=set(unique_hosts))
    has_output = any(line.strip() for line in result.stdout.splitlines())
    if has_output and parsed.skipped_lines and not parsed.live_hosts:
        raise HttpxError(f"HTTPX output could not be parsed as JSON results. {NOT_PD_HINT}")
    return parsed
