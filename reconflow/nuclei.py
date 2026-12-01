"""Nuclei adapter (safe, non-destructive checks on live URLs found by HTTPX).

Nuclei (https://github.com/projectdiscovery/nuclei) is an external tool by ProjectDiscovery,
and its checks come from the community nuclei-templates project. Nuclei sends HTTP and TLS
requests to the given URLs, so it is only used in active mode with --use-tools --authorized.
ReconFlow just runs it with a fixed, safe template selection and parses its JSONL output.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from . import runner
from .models import SEVERITY_ORDER, Finding

TOOL = "nuclei"
DEFAULT_TIMEOUT = 300   # seconds for the whole Nuclei run
MAX_FINDINGS = 1000     # keep reports readable
MAX_TEXT = 500          # longest description / remediation / evidence kept in reports

# --- Safe-template allowlist ------------------------------------------------------------
# Only these template paths are loaded. Paths are relative to the local nuclei-templates
# directory (Nuclei resolves them itself). Nuclei loads each template once, even when a file
# is listed in more than one category.
SAFE_TEMPLATE_CATEGORIES = {
    "Misconfiguration": ["http/misconfiguration/"],
    "Security headers": [
        "http/misconfiguration/http-missing-security-headers.yaml",
        "http/misconfiguration/weak-csp-detect.yaml",
        "http/misconfiguration/weak-hsts-detect.yaml",
        "http/misconfiguration/csp-script-src-wildcard.yaml",
    ],
    "SSL/TLS": ["ssl/"],
    "Public exposure": ["http/exposures/"],
    "Technology detection": ["http/technologies/"],
}

# Only HTTP and SSL/TLS templates run (no code, headless, JavaScript, network, DNS or file templates).
ALLOWED_PROTOCOLS = ["http", "ssl"]

# Templates with any of these tags are never run, even inside the allowed folders.
EXCLUDED_TAGS = [
    # denial of service, fuzzing and brute force
    "dos", "fuzz", "fuzzing", "bruteforce", "brute-force",
    # credential attacks
    "default-login", "creds-stuffing",
    # intrusive or destructive ("instrusive" is a misspelling used by some templates)
    "intrusive", "instrusive",
    # exploitation and injection checks
    "rce", "sqli", "xss", "lfi", "rfi", "ssrf", "ssti", "xxe", "injection", "deserialization",
    "traversal", "file-upload", "log4j", "redirect", "auth-bypass", "bypass", "exploit",
    "cve", "kev", "edb", "packetstorm",
    # out-of-band callbacks to third-party servers
    "oast", "oob",
    # using the target as a proxy, enumerating users, subdomain takeover checks
    "proxy", "enum", "takeover",
    # excluded by Nuclei's own default ignore list
    "local", "txt-service",
]

# Individual templates in the allowed folders that change state or send many requests,
# but are not tagged accordingly. Template ID -> reason it is excluded.
EXCLUDED_TEMPLATE_IDS = {
    "nacos-create-user": "creates a user account",
    "unauthenticated-varnish-cache-purge": "purges the server cache",
    "dragonfly-public-signup": "registers an account",
    "graphql-alias-batching": "tests rate-limit evasion",
    "graphql-array-batching": "tests rate-limit evasion",
    "graphql-directive-overloading": "tests resource exhaustion",
    "zip-backup-files": "guesses about 1,300 backup file names",
    "gitlab-api-user-enum": "enumerates user accounts",
}

# Flags confirmed against `nuclei -h` (v3.11.1). Conservative settings:
#   -ni           no interactsh: no out-of-band callbacks to third-party servers
#   -nh           no extra HTTPX probing: only the exact URLs given are scanned
#   -dr           never follow redirects, so requests stay on the given hosts
#   -rl 20        at most 20 requests/second in total
#   -c 10 -bs 5   10 templates in parallel, 5 hosts per template
#   -timeout 10 -retries 1   10 s per request, 1 retry
#   -mhe 10       stop scanning a host after 10 errors
#   -or -ot       keep raw requests/responses and encoded templates out of the output
# DAST/fuzzing (-dast), headless (-headless), code templates (-code), automatic scan (-as),
# cloud upload (-pd) and template updates are NOT enabled. Nuclei never changes anything
# on the target or fixes anything automatically.
BASE_COMMAND = [
    TOOL, "-silent", "-jsonl", "-nc", "-duc", "-ni", "-nh", "-dr", "-or", "-ot",
    "-rl", "20", "-c", "10", "-bs", "5", "-timeout", "10", "-retries", "1", "-mhe", "10",
]

SEVERITIES = SEVERITY_ORDER + ["unknown"]   # critical, high, medium, low, info, unknown


class NucleiError(RuntimeError):
    """Raised when Nuclei is missing, fails, times out, or returns unusable output."""


@dataclass
class NucleiResult:
    findings: list[Finding] = field(default_factory=list)
    skipped_lines: int = 0      # output lines that were not valid Nuclei JSON
    out_of_scope: int = 0       # findings on hosts we did not ask to scan (dropped)
    truncated: int = 0          # findings dropped because of MAX_FINDINGS


def template_paths() -> list[str]:
    """All allowlisted template paths, without duplicates, in a stable order."""
    paths: list[str] = []
    for category_paths in SAFE_TEMPLATE_CATEGORIES.values():
        for path in category_paths:
            if path not in paths:
                paths.append(path)
    return paths


def build_command() -> list[str]:
    """Nuclei command with the safe-template selection. URLs are passed on standard input."""
    cmd = list(BASE_COMMAND)
    for path in template_paths():
        cmd += ["-t", path]
    cmd += ["-pt", ",".join(ALLOWED_PROTOCOLS),
            "-etags", ",".join(EXCLUDED_TAGS),
            "-eid", ",".join(EXCLUDED_TEMPLATE_IDS)]
    return cmd


def normalize_severity(value) -> str:
    """Lower-case severity; anything Nuclei does not define becomes 'unknown'."""
    severity = str(value or "").strip().lower()
    return severity if severity in SEVERITIES else "unknown"


def _clean(value, limit: int = MAX_TEXT) -> str:
    """Collapse whitespace and shorten long text."""
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _hostname(value: str) -> str:
    """Host name from a URL or a host:port value (SSL templates report host:port)."""
    value = value.strip()
    if not value:
        return ""
    parts = urlsplit(value if "://" in value else f"//{value}")
    return (parts.hostname or "").rstrip(".")


def parse_output(text: str, allowed_hosts: set[str] | None = None) -> NucleiResult:
    """Turn Nuclei JSONL output into de-duplicated Finding objects, most severe first."""
    result = NucleiResult()
    seen: dict[tuple[str, str, str], Finding] = {}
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
        template_id = _clean(record.get("template-id"), 200)
        matched_at = _clean(record.get("matched-at") or record.get("url") or record.get("host"), 1000)
        host = _hostname(matched_at) or _hostname(str(record.get("host") or ""))
        if not template_id or not host:
            result.skipped_lines += 1
            continue
        if allowed_hosts is not None and host not in allowed_hosts:
            result.out_of_scope += 1
            continue

        matcher = _clean(record.get("matcher-name"), 200)
        key = (template_id, matcher, matched_at.lower())
        if key in seen:
            continue
        info = record.get("info") if isinstance(record.get("info"), dict) else {}
        evidence_parts = []
        if matcher:
            evidence_parts.append(f"matcher={matcher}")
        extracted = record.get("extracted-results")
        if isinstance(extracted, list) and extracted:
            evidence_parts.append("extracted=" + ", ".join(str(x) for x in extracted[:5]))
        evidence_parts.append(f"matched at {matched_at}")
        seen[key] = Finding(
            title=_clean(info.get("name"), 200) or template_id,
            severity=normalize_severity(info.get("severity")),
            host=host,
            evidence=_clean("; ".join(evidence_parts)),
            source="nuclei",
            template_id=template_id,
            matched_at=matched_at,
            description=_clean(info.get("description")),
            remediation=_clean(info.get("remediation")),
        )

    findings = sorted(seen.values(), key=lambda f: (SEVERITIES.index(f.severity), f.template_id,
                                                    f.host, f.matched_at, f.evidence))
    if len(findings) > MAX_FINDINGS:
        result.truncated = len(findings) - MAX_FINDINGS
        findings = findings[:MAX_FINDINGS]
    result.findings = findings
    return result


def run_nuclei(urls: list[str], timeout: float = DEFAULT_TIMEOUT) -> NucleiResult:
    """Run the safe template selection against the given live URLs. Raises NucleiError on any problem."""
    seeds = sorted({u.strip() for u in urls
                    if urlsplit(u.strip()).scheme.lower() in ("http", "https") and _hostname(u)})
    if not seeds:
        return NucleiResult()
    if not runner.is_installed(TOOL):
        raise NucleiError(
            "Nuclei is not installed or not on PATH. Install it from "
            "https://github.com/projectdiscovery/nuclei, or run without --use-tools for sample data."
        )

    result = runner.run_command(build_command(), timeout=timeout, input_text="\n".join(seeds) + "\n")
    if result.timed_out:
        raise NucleiError(f"Nuclei timed out after {timeout} seconds while scanning {len(seeds)} URLs. "
                          "Try a larger --timeout.")
    if result.error:
        raise NucleiError(result.error)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()[-300:] or "no error output"
        raise NucleiError(f"Nuclei failed with exit code {result.returncode}: {detail} "
                          "(are the nuclei-templates installed? see `nuclei -h` / `nuclei -ut`)")

    allowed_hosts = {_hostname(seed) for seed in seeds}
    parsed = parse_output(result.stdout, allowed_hosts=allowed_hosts)
    has_output = any(line.strip() for line in result.stdout.splitlines())
    if has_output and parsed.skipped_lines and not parsed.findings and not parsed.out_of_scope:
        raise NucleiError("Nuclei output could not be parsed as JSON results.")
    return parsed
