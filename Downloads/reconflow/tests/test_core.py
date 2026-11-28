"""Core tests. They use sample data only and never contact real websites."""

import csv
import json

import pytest

from reconflow.cli import main
from reconflow.demo_data import build_scan_result
from reconflow.reporting import write_reports
from reconflow.scope import (AuthorizationError, ScopeError, is_in_scope, normalize_target,
                             require_authorization, split_by_scope)


# --- Scope validation -------------------------------------------------------

@pytest.mark.parametrize("raw, expected", [
    ("example.com", "example.com"),
    ("  Example.COM ", "example.com"),
    ("https://www.example.com/login?x=1", "www.example.com"),
    ("example.com:8443", "example.com"),
    ("example.com.", "example.com"),
])
def test_normalize_valid_targets(raw, expected):
    assert normalize_target(raw) == expected


@pytest.mark.parametrize("raw", [
    "", "   ", "localhost", "example", "192.168.1.1", "*.example.com", "exa mple.com",
    "-bad.example.com", "user@example.com", "printer.local", "example.123",
])
def test_invalid_targets_rejected(raw):
    with pytest.raises(ScopeError):
        normalize_target(raw)


def test_scope_matching():
    assert is_in_scope("example.com", "example.com")
    assert is_in_scope("api.dev.example.com", "example.com")
    assert not is_in_scope("notexample.com", "example.com")
    assert not is_in_scope("example.com.evil.net", "example.com")


def test_split_by_scope_deduplicates():
    in_scope, out = split_by_scope(["www.example.com", "WWW.example.com.", "cdn.other.net"], "example.com")
    assert in_scope == ["www.example.com"]
    assert out == ["cdn.other.net"]


# --- Authorization ------------------------------------------------------------

def test_passive_needs_no_authorization():
    require_authorization("passive", authorized=False)


@pytest.mark.parametrize("mode", ["discovery", "active"])
def test_discovery_and_active_require_authorization(mode):
    with pytest.raises(AuthorizationError):
        build_scan_result("example.com", mode, authorized=False)


# --- Scan modes ---------------------------------------------------------------

def test_passive_mode_has_only_passive_data():
    result = build_scan_result("example.com", "passive")
    assert result.subdomains
    assert result.live_hosts == [] and result.open_ports == [] and result.findings == []
    assert all(s.ips == [] for s in result.subdomains)


def test_discovery_mode_adds_live_hosts_but_no_ports():
    result = build_scan_result("example.com", "discovery", authorized=True)
    assert result.live_hosts and result.technologies()
    assert result.open_ports == [] and result.findings == []


def test_active_mode_adds_ports_and_findings():
    result = build_scan_result("example.com", "active", authorized=True)
    assert result.open_ports and result.findings


def test_results_are_in_scope_and_deduplicated():
    result = build_scan_result("example.com", "active", authorized=True)
    names = [s.name for s in result.subdomains]
    assert len(names) == len(set(names))
    assert all(is_in_scope(n, "example.com") for n in names)
    assert result.out_of_scope == ["cdn.thirdparty-cdn.net"]


def test_unknown_mode_rejected():
    with pytest.raises(ValueError):
        build_scan_result("example.com", "aggressive")


# --- Reports ------------------------------------------------------------------

def test_reports_are_written(tmp_path):
    result = build_scan_result("example.com", "active", authorized=True)
    paths = write_reports(result, tmp_path)

    data = json.loads(paths["json"].read_text())
    assert data["target"] == "example.com" and data["mode"] == "active"
    assert data["summary"]["open_ports"] == len(result.open_ports)

    with paths["csv"].open() as fh:
        rows = list(csv.DictReader(fh))
    assert {"subdomain", "live_host", "open_port", "finding"} <= {r["type"] for r in rows}

    html = paths["html"].read_text()
    assert "active mode" in html and "SAMPLE DATA" in html


def test_html_escapes_values(tmp_path):
    result = build_scan_result("example.com", "active", authorized=True)
    result.findings[0].evidence = "<script>alert(1)</script>"
    html = write_reports(result, tmp_path)["html"].read_text()
    assert "<script>alert(1)</script>" not in html


# --- CLI ----------------------------------------------------------------------

def test_cli_demo_creates_reports_for_all_modes(tmp_path):
    assert main(["demo", "--out", str(tmp_path)]) == 0
    modes = {json.loads(p.read_text())["mode"] for p in tmp_path.glob("*.json")}
    assert modes == {"passive", "discovery", "active"}
    assert len(list(tmp_path.glob("*.csv"))) == 3 and len(list(tmp_path.glob("*.html"))) == 3


def test_cli_passive_scan(tmp_path):
    assert main(["scan", "--target", "example.com", "--mode", "passive", "--out", str(tmp_path)]) == 0


def test_cli_blocks_unauthorized_active_scan(tmp_path, capsys):
    code = main(["scan", "--target", "example.com", "--mode", "active", "--out", str(tmp_path)])
    assert code == 3
    assert "--authorized" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []


def test_cli_rejects_invalid_target(tmp_path, capsys):
    assert main(["scan", "--target", "localhost", "--out", str(tmp_path)]) == 2
    assert "Invalid target" in capsys.readouterr().err
