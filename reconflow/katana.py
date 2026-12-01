"""Katana adapter (shallow web crawling of live URLs found by HTTPX).

Katana (https://github.com/projectdiscovery/katana) is an external tool by ProjectDiscovery.
It sends HTTP requests to the given URLs, so it is only used in active mode with
--use-tools --authorized. ReconFlow just runs it and parses its JSONL output.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

from . import runner
from .models import Endpoint

TOOL = "katana"
DEFAULT_TIMEOUT = 300   # seconds for the whole Katana run
MAX_ENDPOINTS = 1000    # keep reports readable

# Flags confirmed against `katana -h` (v1.8.0). Conservative, read-only settings:
#   -d 2          shallow crawl depth
#   -fs fqdn      only follow links on the exact host of each input URL
#   -c 5 -p 5     5 fetchers, 5 URLs at a time
#   -rl 20        at most 20 requests/second
#   -timeout 10 -retry 1 -ct 60s   10 s per request, 1 retry, 60 s crawl time per URL
#   -iqp          don't re-crawl the same path with different query values
#   -or -ob       keep raw requests/bodies out of the output
# Form filling (-aff), headless browsing (-hl) and JS crawling (-jc) are NOT enabled,
# so Katana only follows links with GET requests and never submits forms.
COMMAND = [
    TOOL, "-silent", "-jsonl", "-nc", "-duc",
    "-d", "2", "-fs", "fqdn", "-c", "5", "-p", "5", "-rl", "20",
    "-timeout", "10", "-retry", "1", "-ct", "60s", "-iqp", "-or", "-ob",
]


class KatanaError(RuntimeError):
    """Raised when Katana is missing, fails, times out, or returns unusable output."""


@dataclass
class KatanaResult:
    endpoints: list[Endpoint] = field(default_factory=list)
    skipped_lines: int = 0      # output lines that were not valid Katana JSON
    out_of_scope: int = 0       # endpoints on hosts we did not ask to crawl (dropped)
    truncated: int = 0          # endpoints dropped because of MAX_ENDPOINTS


def build_command() -> list[str]:
    # Seed URLs are passed on standard input, one per line.
    return list(COMMAND)


def normalize_url(url: str) -> str | None:
    """Lower-case scheme and host, drop the #fragment. Returns None for non-HTTP(S) URLs."""
    parts = urlsplit(url.strip())
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return None
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", parts.query, ""))


def parse_output(text: str, allowed_hosts: set[str] | None = None) -> KatanaResult:
    """Turn Katana JSONL output into de-duplicated Endpoint objects (one per method + URL)."""
    result = KatanaResult()
    seen: dict[tuple[str, str], Endpoint] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except ValueError:
            result.skipped_lines += 1
            continue
        request = record.get("request") if isinstance(record, dict) else None
        if not isinstance(request, dict):
            result.skipped_lines += 1
            continue
        url = normalize_url(str(request.get("endpoint") or ""))
        if url is None:
            result.skipped_lines += 1
            continue
        host = urlsplit(url).hostname
        if allowed_hosts is not None and host not in allowed_hosts:
            result.out_of_scope += 1
            continue

        method = str(request.get("method") or "GET").upper()
        key = (method, url)
        if key in seen:
            continue
        response = record.get("response") if isinstance(record.get("response"), dict) else {}
        status = response.get("status_code")
        seen[key] = Endpoint(
            url=url,
            method=method,
            status_code=status if isinstance(status, int) else None,
            found_on=str(request.get("source") or ""),
            source="katana",
        )

    endpoints = [seen[key] for key in sorted(seen, key=lambda k: (k[1], k[0]))]
    if len(endpoints) > MAX_ENDPOINTS:
        result.truncated = len(endpoints) - MAX_ENDPOINTS
        endpoints = endpoints[:MAX_ENDPOINTS]
    result.endpoints = endpoints
    return result


def run_katana(urls: list[str], timeout: float = DEFAULT_TIMEOUT) -> KatanaResult:
    """Crawl the given live URLs with Katana. Raises KatanaError on any problem."""
    seeds = sorted({u for u in (normalize_url(url) for url in urls) if u})
    if not seeds:
        return KatanaResult()
    if not runner.is_installed(TOOL):
        raise KatanaError(
            "Katana is not installed or not on PATH. Install it from "
            "https://github.com/projectdiscovery/katana, or run without --use-tools for sample data."
        )

    result = runner.run_command(build_command(), timeout=timeout, input_text="\n".join(seeds) + "\n")
    if result.timed_out:
        raise KatanaError(f"Katana timed out after {timeout} seconds while crawling {len(seeds)} URLs.")
    if result.error:
        raise KatanaError(result.error)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()[-300:] or "no error output"
        raise KatanaError(f"Katana failed with exit code {result.returncode}: {detail}")

    allowed_hosts = {urlsplit(seed).hostname for seed in seeds}
    parsed = parse_output(result.stdout, allowed_hosts=allowed_hosts)
    has_output = any(line.strip() for line in result.stdout.splitlines())
    if has_output and parsed.skipped_lines and not parsed.endpoints and not parsed.out_of_scope:
        raise KatanaError("Katana output could not be parsed as JSON results.")
    return parsed
