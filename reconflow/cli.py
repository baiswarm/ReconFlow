"""Command-line interface.

    python -m reconflow.cli demo
    python -m reconflow.cli scan --target example.com --mode passive
    python -m reconflow.cli scan --target example.com --mode passive --use-tools   # real Subfinder
    python -m reconflow.cli scan --target example.com --mode discovery --authorized
    python -m reconflow.cli scan --target example.com --mode discovery --use-tools --authorized  # Subfinder → DNSX → HTTPX
    python -m reconflow.cli scan --target example.com --mode active --authorized
    python -m reconflow.cli scan --target example.com --mode active --use-tools --authorized  # ... → Naabu → Nmap → Katana → Nuclei
"""

from __future__ import annotations

import argparse
import sys

from . import ETHICAL_WARNING, PROJECT_NAME
from .active_scan import run_active_scan
from .demo_data import build_scan_result
from .discovery_scan import run_discovery_scan
from .dnsx import DnsxError
from .httpx_probe import HttpxError
from .katana import KatanaError
from .models import SCAN_MODES, ScanResult
from .naabu import NaabuError
from .nmap_scan import NmapError
from .nuclei import NucleiError
from .passive_scan import run_passive_scan
from .reporting import write_reports
from .scope import AuthorizationError, ScopeError, require_authorization
from .subfinder import DEFAULT_TIMEOUT, SubfinderError

DEMO_TARGET = "example.com"


def print_summary(result: ScanResult, paths: dict) -> None:
    s = result.summary()
    print(f"\n[{result.mode.upper()}] {result.target}")
    print(f"  subdomains={s['subdomains']} live_hosts={s['live_hosts']} technologies={s['technologies']} "
          f"open_ports={s['open_ports']} findings={s['findings']} out_of_scope_rejected={s['out_of_scope_rejected']}")
    if "endpoints" in s:
        print(f"  endpoints={s['endpoints']}")
    for warning in result.warnings:
        print(f"  warning: {warning}")
    for kind, path in paths.items():
        print(f"  {kind.upper():<5} {path}")


def run_demo(out_dir: str) -> int:
    """Generate one report per mode from sample data. No network requests are made."""
    print("Demo mode: generating reports from built-in sample data (no network requests).")
    for mode in SCAN_MODES:
        result = build_scan_result(DEMO_TARGET, mode, authorized=(mode != "passive"))
        print_summary(result, write_reports(result, out_dir))
    print("\nOpen the dashboard with: streamlit run reconflow/dashboard.py")
    return 0


def run_scan(target: str, mode: str, authorized: bool, out_dir: str,
             use_tools: bool = False, timeout: float = DEFAULT_TIMEOUT) -> int:
    if use_tools:
        if timeout <= 0:
            print("--timeout must be greater than 0.", file=sys.stderr)
            return 2
        if mode == "passive":
            print(f"Passive scan with Subfinder (timeout {timeout:g}s). No requests are sent to the target.")
            result = run_passive_scan(target, timeout=timeout)
        elif mode == "discovery":
            require_authorization(mode, authorized)   # checked before any tool runs
            print(f"Discovery scan with Subfinder → DNSX → HTTPX (timeout {timeout:g}s per tool). "
                  "DNSX sends DNS queries and HTTPX sends HTTP requests to discovered hosts.")
            result = run_discovery_scan(target, authorized, timeout=timeout)
        else:
            require_authorization(mode, authorized)   # checked before any tool runs
            print(f"Active scan with Subfinder → DNSX → HTTPX → Naabu → Nmap → Katana → Nuclei "
                  f"(timeout {timeout:g}s per tool). "
                  "Naabu connects to the top 100 TCP ports of resolved in-scope hosts; Nmap identifies "
                  "services only on the ports Naabu found open; Katana crawls live in-scope URLs (depth 2); "
                  "Nuclei runs safe, non-destructive templates on the same URLs.")
            result = run_active_scan(target, authorized, timeout=timeout)
    else:
        result = build_scan_result(target, mode, authorized)
    print_summary(result, write_reports(result, out_dir))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="reconflow", description=PROJECT_NAME, epilog=ETHICAL_WARNING)
    sub = parser.add_subparsers(dest="command", required=True)

    demo = sub.add_parser("demo", help="generate sample reports for all three modes")
    demo.add_argument("--out", default="reports", help="output directory (default: reports)")

    scan = sub.add_parser("scan", help="run a scan (sample data in this MVP)")
    scan.add_argument("--target", required=True, help="domain you own or are authorized to test")
    scan.add_argument("--mode", choices=SCAN_MODES, default="passive", help="scan mode (default: passive)")
    scan.add_argument("--authorized", action="store_true",
                      help="confirm you have written permission (required for discovery and active)")
    scan.add_argument("--use-tools", action="store_true",
                      help="use real tools instead of sample data "
                           "(passive: Subfinder; discovery: Subfinder → DNSX → HTTPX; "
                           "active: + Naabu → Nmap → Katana → Nuclei; discovery and active need --authorized)")
    scan.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                      help=f"tool timeout in seconds (default: {DEFAULT_TIMEOUT})")
    scan.add_argument("--out", default="reports", help="output directory (default: reports)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    print(f"{PROJECT_NAME}\nWARNING: {ETHICAL_WARNING}")
    try:
        if args.command == "demo":
            return run_demo(args.out)
        return run_scan(args.target, args.mode, args.authorized, args.out, args.use_tools, args.timeout)
    except (SubfinderError, DnsxError, HttpxError, NaabuError, NmapError, KatanaError, NucleiError) as exc:
        print(f"Tool error: {exc}", file=sys.stderr)
        return 4
    except ScopeError as exc:
        print(f"Invalid target: {exc}", file=sys.stderr)
        return 2
    except AuthorizationError as exc:
        print(f"Authorization required: {exc}", file=sys.stderr)
        return 3
    except OSError as exc:
        print(f"Could not write reports: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
