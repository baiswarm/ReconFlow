"""Simple data classes that hold the results of a scan."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

# The three scan modes, from safest to most intrusive.
PASSIVE = "passive"
DISCOVERY = "discovery"
ACTIVE = "active"
SCAN_MODES = (PASSIVE, DISCOVERY, ACTIVE)

MODE_DESCRIPTIONS = {
    PASSIVE: "Uses third-party sources only (CT logs, passive DNS, web archives). "
             "No requests are sent to the target.",
    DISCOVERY: "Passive results plus DNS resolution and HTTP probing of discovered hosts. "
               "Requires authorization.",
    ACTIVE: "Discovery results plus port scanning, service detection and safe checks. "
            "Requires authorization.",
}

# External tools each mode would use. They are optional in this MVP.
MODE_TOOLS = {
    PASSIVE: ["subfinder", "assetfinder", "amass", "gau", "waybackurls"],
    DISCOVERY: ["subfinder", "assetfinder", "amass", "gau", "waybackurls", "dnsx", "httpx"],
    ACTIVE: ["subfinder", "assetfinder", "amass", "gau", "waybackurls", "dnsx", "httpx",
             "naabu", "nmap", "katana", "nuclei"],
}

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def now_iso() -> str:
    """Current UTC time as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Subdomain:
    name: str
    source: str
    ips: list[str] = field(default_factory=list)


@dataclass
class LiveHost:
    url: str
    status_code: int
    title: str
    server: str
    technologies: list[str]
    source: str = "httpx"


@dataclass
class OpenPort:
    host: str
    port: int
    protocol: str
    service: str
    source: str = "nmap"


@dataclass
class Finding:
    title: str
    severity: str
    host: str
    evidence: str
    source: str = "nuclei"


@dataclass
class ScanResult:
    target: str
    mode: str
    authorized: bool
    data_source: str = "sample"          # "sample" until real tools are integrated
    started_at: str = field(default_factory=now_iso)
    ended_at: str = ""
    subdomains: list[Subdomain] = field(default_factory=list)
    live_hosts: list[LiveHost] = field(default_factory=list)
    open_ports: list[OpenPort] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)

    def technologies(self) -> list[str]:
        """Unique technologies seen across all live hosts, sorted."""
        techs = set()
        for host in self.live_hosts:
            techs.update(host.technologies)
        return sorted(techs)

    def summary(self) -> dict:
        """Counts shown at the top of every report."""
        by_severity = {sev: 0 for sev in SEVERITY_ORDER}
        for finding in self.findings:
            by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        return {
            "subdomains": len(self.subdomains),
            "live_hosts": len(self.live_hosts),
            "technologies": len(self.technologies()),
            "open_ports": len(self.open_ports),
            "findings": len(self.findings),
            "findings_by_severity": by_severity,
            "out_of_scope_rejected": len(self.out_of_scope),
            "warnings": len(self.warnings),
        }

    def to_dict(self) -> dict:
        data = asdict(self)
        data["mode_description"] = MODE_DESCRIPTIONS[self.mode]
        data["technologies"] = self.technologies()
        data["summary"] = self.summary()
        return data
