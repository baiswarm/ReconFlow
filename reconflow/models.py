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
    content_length: int | None = None    # optional: filled by real HTTPX scans
    location: str = ""                   # optional: redirect target, if any


@dataclass
class OpenPort:
    host: str
    port: int
    protocol: str
    service: str
    source: str = "nmap"
    ip: str = ""                         # optional: filled by real Naabu scans
    state: str = ""                      # optional: filled by real Nmap scans (open/closed/filtered)
    product: str = ""                    # optional: e.g. "nginx"
    version: str = ""                    # optional: e.g. "1.18.0 (Ubuntu)"


@dataclass
class Endpoint:
    url: str
    method: str = "GET"
    status_code: int | None = None
    found_on: str = ""                   # page where the link was found
    source: str = "katana"


@dataclass
class Finding:
    title: str
    severity: str
    host: str
    evidence: str
    source: str = "nuclei"
    template_id: str = ""                # optional: filled by real Nuclei scans
    matched_at: str = ""                 # optional: exact URL or host:port that matched
    description: str = ""                # optional: from the Nuclei template
    remediation: str = ""                # optional: from the Nuclei template, when provided


@dataclass
class ScanResult:
    target: str
    mode: str
    authorized: bool
    data_source: str = "sample"          # "sample" (demo data) or "tools" (real tool output)
    started_at: str = field(default_factory=now_iso)
    ended_at: str = ""
    subdomains: list[Subdomain] = field(default_factory=list)
    live_hosts: list[LiveHost] = field(default_factory=list)
    open_ports: list[OpenPort] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    endpoints: list[Endpoint] = field(default_factory=list)   # filled by real active scans (Katana)

    def has_endpoint_data(self) -> bool:
        """Endpoints appear in reports only for real active scans, so sample reports keep their shape."""
        return bool(self.endpoints) or (self.data_source == "tools" and self.mode == ACTIVE)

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
        counts = {
            "subdomains": len(self.subdomains),
            "live_hosts": len(self.live_hosts),
            "technologies": len(self.technologies()),
            "open_ports": len(self.open_ports),
            "findings": len(self.findings),
            "findings_by_severity": by_severity,
            "out_of_scope_rejected": len(self.out_of_scope),
            "warnings": len(self.warnings),
        }
        if self.has_endpoint_data():
            counts["endpoints"] = len(self.endpoints)
        return counts

    def to_dict(self) -> dict:
        data = asdict(self)
        # Optional HTTP fields are only included when a tool collected them,
        # so sample/demo reports keep exactly the same shape as before.
        for host in data["live_hosts"]:
            for key in ("content_length", "location"):
                if host[key] in (None, ""):
                    del host[key]
        for port in data["open_ports"]:
            for key in ("ip", "state", "product", "version"):
                if not port[key]:
                    del port[key]
        for finding in data["findings"]:
            for key in ("template_id", "matched_at", "description", "remediation"):
                if not finding[key]:
                    del finding[key]
        if not self.has_endpoint_data():
            del data["endpoints"]
        data["mode_description"] = MODE_DESCRIPTIONS[self.mode]
        data["technologies"] = self.technologies()
        data["summary"] = self.summary()
        return data
