"""Sample reconnaissance data used by demo mode and by the MVP scan modes.

No network requests are made here. IP addresses come from the RFC 5737
documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), so the
sample data can never point at a real system.
"""

from __future__ import annotations

import shutil

from .models import (ACTIVE, DISCOVERY, MODE_TOOLS, PASSIVE, SCAN_MODES, Finding, LiveHost, OpenPort,
                     ScanResult, Subdomain, now_iso)
from .scope import normalize_target, require_authorization, split_by_scope

# Raw passive results as (hostname template, source tool). Duplicates and one
# out-of-scope host are included on purpose to show de-duplication and scope checks.
SAMPLE_PASSIVE = [
    ("{t}", "crt.sh"),
    ("www.{t}", "subfinder"),
    ("www.{t}", "crt.sh"),                 # duplicate -> removed
    ("api.{t}", "subfinder"),
    ("dev.{t}", "assetfinder"),
    ("mail.{t}", "amass"),
    ("staging.{t}", "crt.sh"),
    ("cdn.thirdparty-cdn.net", "assetfinder"),  # out of scope -> rejected
]

SAMPLE_IPS = {
    "{t}": ["192.0.2.10"],
    "www.{t}": ["192.0.2.10"],
    "api.{t}": ["198.51.100.20"],
    "dev.{t}": ["203.0.113.30"],
    "mail.{t}": ["198.51.100.40"],
    "staging.{t}": ["203.0.113.50"],
}

SAMPLE_LIVE_HOSTS = [
    ("https://{t}", 301, "Moved Permanently", "nginx", ["Nginx"]),
    ("https://www.{t}", 200, "Welcome", "nginx", ["Nginx", "React", "Google Analytics"]),
    ("https://api.{t}", 200, "API Gateway", "nginx", ["Nginx", "Express", "Node.js"]),
    ("https://dev.{t}", 403, "Forbidden", "Apache/2.4.41", ["Apache HTTP Server", "PHP"]),
    ("https://staging.{t}", 200, "Staging - Login", "Apache/2.4.41", ["Apache HTTP Server", "WordPress", "PHP"]),
]

SAMPLE_PORTS = [
    ("www.{t}", 80, "tcp", "http (nginx)"),
    ("www.{t}", 443, "tcp", "https (nginx)"),
    ("api.{t}", 443, "tcp", "https (nginx)"),
    ("dev.{t}", 22, "tcp", "ssh (OpenSSH 8.2)"),
    ("dev.{t}", 443, "tcp", "https (Apache httpd 2.4.41)"),
    ("staging.{t}", 443, "tcp", "https (Apache httpd 2.4.41)"),
    ("mail.{t}", 25, "tcp", "smtp (Postfix)"),
]

SAMPLE_FINDINGS = [
    ("Staging environment publicly reachable", "medium", "https://staging.{t}",
     "HTTP 200 with page title 'Staging - Login'", "httpx"),
    ("Outdated Apache version disclosed", "low", "https://dev.{t}",
     "Server header: Apache/2.4.41", "nuclei"),
    ("WordPress detected", "info", "https://staging.{t}",
     "Technology fingerprint matched WordPress", "nuclei"),
    ("Missing HSTS header", "low", "https://www.{t}",
     "Response has no Strict-Transport-Security header", "nuclei"),
    ("SSH service exposed", "info", "dev.{t}", "Port 22/tcp open: OpenSSH 8.2", "nmap"),
]


def missing_tools(mode: str) -> list[str]:
    """External tools for this mode that are not on PATH. They are optional in the MVP."""
    return [tool for tool in MODE_TOOLS[mode] if shutil.which(tool) is None]


def build_scan_result(target: str, mode: str = PASSIVE, authorized: bool = False) -> ScanResult:
    """Validate the request, then fill a ScanResult with sample data for the chosen mode.

    passive   -> subdomains only
    discovery -> + resolved IPs and live HTTP hosts (with technologies)
    active    -> + open ports and findings
    """
    if mode not in SCAN_MODES:
        raise ValueError(f"Unknown mode '{mode}'. Choose one of: {', '.join(SCAN_MODES)}.")
    target = normalize_target(target)
    require_authorization(mode, authorized)

    result = ScanResult(target=target, mode=mode, authorized=authorized)

    # 1. Passive discovery, scope check and de-duplication.
    raw_hosts = [(tpl.format(t=target), source) for tpl, source in SAMPLE_PASSIVE]
    in_scope, out_of_scope = split_by_scope([host for host, _ in raw_hosts], target)
    result.out_of_scope = out_of_scope
    for host in in_scope:
        first_source = next(source for h, source in raw_hosts if h == host)
        result.subdomains.append(Subdomain(name=host, source=first_source))
    for host in out_of_scope:
        result.warnings.append(f"Rejected out-of-scope host: {host}")

    # 2. Discovery: DNS resolution + HTTP probing.
    if mode in (DISCOVERY, ACTIVE):
        ips_by_host = {tpl.format(t=target): ips for tpl, ips in SAMPLE_IPS.items()}
        for sub in result.subdomains:
            sub.ips = ips_by_host.get(sub.name, [])
        for url, status, title, server, techs in SAMPLE_LIVE_HOSTS:
            result.live_hosts.append(LiveHost(url.format(t=target), status, title, server, techs))

    # 3. Active: ports, services and safe checks.
    if mode == ACTIVE:
        for host, port, proto, service in SAMPLE_PORTS:
            result.open_ports.append(OpenPort(host.format(t=target), port, proto, service))
        for title, severity, host, evidence, source in SAMPLE_FINDINGS:
            result.findings.append(Finding(title, severity, host.format(t=target), evidence, source))

    result.warnings.insert(0, "Results come from built-in sample data. No real reconnaissance was performed.")
    absent = missing_tools(mode)
    if absent:
        result.warnings.append("Optional external tools not installed: " + ", ".join(absent))
    result.ended_at = now_iso()
    return result
