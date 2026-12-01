"""Nmap adapter (service and version detection on ports already found by Naabu).

Nmap (https://nmap.org) is an external tool by the Nmap Project. ReconFlow runs it
only in active mode with --use-tools --authorized, and only against the exact
host:port pairs that Naabu reported open.

Each host is scanned separately with just its own ports, using:
  -sT               TCP connect scan (no raw packets, no root, no UDP)
  -sV --version-light  light service/version detection (intensity 2)
  -Pn -n            skip host discovery (Naabu already found open ports) and reverse DNS
  --max-retries 1, --max-rate 50, --host-timeout   conservative limits
  -oX -             XML output on stdout for reliable parsing
No -sC / --script options are used. (Nmap's -sV itself may run its built-in
"version" category detection scripts; these only identify services.)

(This module is named nmap_scan.py so it can never shadow the python-nmap library.)
"""

from __future__ import annotations

import ipaddress
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from . import runner
from .models import OpenPort
from .scope import LABEL_RE

TOOL = "nmap"
DEFAULT_TIMEOUT = 300  # seconds per host


class NmapError(RuntimeError):
    """Raised when Nmap is missing, fails, times out, or returns unusable output."""


@dataclass
class ServiceInfo:
    host: str
    port: int
    protocol: str
    state: str
    service: str = ""
    product: str = ""
    version: str = ""
    ip: str = ""


@dataclass
class NmapResult:
    services: list[ServiceInfo] = field(default_factory=list)
    dropped: int = 0          # results for hosts/ports we did not ask about


def _valid_hostname(host: str) -> bool:
    labels = host.split(".")
    return len(labels) >= 2 and all(LABEL_RE.match(label) for label in labels)


def build_command(host: str, ports: list[int], timeout: float) -> list[str]:
    """Nmap command for one host and its already-discovered TCP ports."""
    if not _valid_hostname(host):                       # also blocks anything starting with "-"
        raise NmapError(f"Refusing to scan invalid host name: {host!r}")
    clean_ports = sorted({int(p) for p in ports if 1 <= int(p) <= 65535})
    if not clean_ports:
        raise NmapError(f"No valid ports to scan for {host}.")
    return [
        TOOL, "-sT", "-sV", "--version-light", "-Pn", "-n",
        "-p", ",".join(str(p) for p in clean_ports),
        "--max-retries", "1", "--max-rate", "50", "--host-timeout", f"{max(1, int(timeout))}s",
        "-oX", "-", host,
    ]


def parse_xml(xml_text: str, requested_host: str, requested_ports: set[int]) -> NmapResult:
    """Parse Nmap XML for one host. Keeps only the requested host and ports.

    Raises NmapError if the text is not valid Nmap XML.
    """
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise NmapError(f"Nmap XML output could not be parsed: {exc}") from None
    if root.tag != "nmaprun":
        raise NmapError("Nmap output is not an <nmaprun> XML document.")

    result = NmapResult()
    seen = set()
    for host_el in root.findall("host"):
        names = {h.get("name", "").lower().rstrip(".") for h in host_el.findall("hostnames/hostname")}
        ip = ""
        for addr in host_el.findall("address"):
            if addr.get("addrtype") in ("ipv4", "ipv6"):
                ip = addr.get("addr", "")
                break
        ports = host_el.findall("ports/port")
        if requested_host not in names:
            result.dropped += len(ports)
            continue
        for port_el in ports:
            protocol = (port_el.get("protocol") or "").lower()
            try:
                port = int(port_el.get("portid", ""))
            except ValueError:
                result.dropped += 1
                continue
            if protocol != "tcp" or port not in requested_ports or (port, protocol) in seen:
                result.dropped += 1
                continue
            seen.add((port, protocol))
            state_el = port_el.find("state")
            svc = port_el.find("service")
            version = ""
            if svc is not None:
                version = svc.get("version", "")
                if svc.get("extrainfo"):                     # e.g. "1.18.0 (Ubuntu)"
                    version = f"{version} ({svc.get('extrainfo')})".strip()
            result.services.append(ServiceInfo(
                host=requested_host, port=port, protocol=protocol,
                state=state_el.get("state", "") if state_el is not None else "",
                service=svc.get("name", "") if svc is not None else "",
                product=svc.get("product", "") if svc is not None else "",
                version=version,
                ip=ip if _is_ip(ip) else "",
            ))
    result.services.sort(key=lambda s: s.port)
    return result


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def run_nmap(open_ports: list[OpenPort], timeout: float = DEFAULT_TIMEOUT) -> NmapResult:
    """Run Nmap once per host on exactly the TCP ports Naabu found. Raises NmapError on any problem."""
    ports_by_host: dict[str, set[int]] = {}
    for p in open_ports:
        if p.protocol == "tcp":
            ports_by_host.setdefault(p.host.lower(), set()).add(p.port)
    if not ports_by_host:
        return NmapResult()
    if not runner.is_installed(TOOL):
        raise NmapError(
            "Nmap is not installed or not on PATH. Install it from https://nmap.org/download, "
            "or run without --use-tools for sample data."
        )

    combined = NmapResult()
    for host in sorted(ports_by_host):
        ports = ports_by_host[host]
        # Small margin so Nmap's own --host-timeout can finish and print XML first.
        run = runner.run_command(build_command(host, sorted(ports), timeout), timeout=timeout + 30)
        if run.timed_out:
            raise NmapError(f"Nmap timed out after {timeout + 30} seconds on {host}.")
        if run.error:
            raise NmapError(run.error)
        if run.returncode != 0:
            detail = (run.stderr or run.stdout).strip()[-300:] or "no error output"
            raise NmapError(f"Nmap failed on {host} with exit code {run.returncode}: {detail}")
        parsed = parse_xml(run.stdout, host, ports)
        combined.services.extend(parsed.services)
        combined.dropped += parsed.dropped
    return combined
