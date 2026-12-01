"""Nuclei and complete active workflow tests. All tools are mocked; no real scans are performed."""

import csv
import json
from pathlib import Path

import pytest

from reconflow import nuclei as nuclei_module
from reconflow import runner
from reconflow.active_scan import run_active_scan
from reconflow.cli import main
from reconflow.nuclei import (EXCLUDED_TAGS, EXCLUDED_TEMPLATE_IDS, SAFE_TEMPLATE_CATEGORIES, NucleiError,
                              build_command, normalize_severity, parse_output, run_nuclei, template_paths)
from reconflow.runner import CommandResult
from reconflow.scope import AuthorizationError

DASHBOARD = Path(__file__).resolve().parent.parent / "reconflow" / "dashboard.py"


def nline(template_id, matched_at, severity="info", name=None, matcher=None, host=None, **info_extra):
    record = {"template-id": template_id,
              "info": {"name": name or template_id, "severity": severity, "tags": ["misconfig"], **info_extra},
              "type": "http", "host": host or matched_at, "matched-at": matched_at,
              "ip": "192.0.2.10", "timestamp": "2026-11-29T00:00:00Z"}
    if matcher:
        record["matcher-name"] = matcher
    return json.dumps(record)


NUCLEI_OUTPUT = "\n".join([
    nline("http-missing-security-headers", "https://www.example.com", name="HTTP Missing Security Headers",
          matcher="content-security-policy", description="Searches for missing\n  HTTP security headers."),
    nline("http-missing-security-headers", "https://www.example.com", name="HTTP Missing Security Headers",
          matcher="strict-transport-security"),                                        # other matcher: kept
    nline("http-missing-security-headers", "https://WWW.example.com", name="HTTP Missing Security Headers",
          matcher="content-security-policy"),                                          # duplicate
    nline("weak-cipher-suites", "www.example.com:443", severity="LOW", name="Weak Cipher Suites",
          host="www.example.com", remediation="Disable weak TLS cipher suites."),      # SSL: host:port
    nline("git-config", "https://www.example.com/.git/config", severity="medium", name="Git Config Exposure",
          remediation="Block access to the .git folder."),
    nline("tech-detect", "https://www.example.com", severity="banana", matcher="nginx"),  # invalid severity
    nline("exposed-panel", "https://evil.other-site.net/admin", severity="high"),      # not a scanned host
    json.dumps({"template-id": "no-host", "info": {"severity": "info"}}),              # no matched-at / host
    json.dumps({"info": {"name": "x"}, "matched-at": "https://www.example.com"}),      # no template id
    "not json",
    "",
])
ALLOWED = {"www.example.com"}

SUBFINDER_OUTPUT = "www.example.com\napi.example.com\ndev.example.com\ncdn.other-site.net\n"
DNSX_OUTPUT = "\n".join([
    json.dumps({"host": "www.example.com", "a": ["192.0.2.10"]}),
    json.dumps({"host": "api.example.com", "a": ["198.51.100.20"]}),
])
HTTPX_OUTPUT = json.dumps({"url": "https://www.example.com", "status_code": 200, "title": "Welcome",
                           "webserver": "nginx", "tech": ["Nginx"]})
NAABU_OUTPUT = json.dumps({"host": "www.example.com", "ip": "192.0.2.10", "port": 443, "protocol": "tcp"})
NMAP_XML = """<?xml version="1.0"?><nmaprun><host><address addr="192.0.2.10" addrtype="ipv4"/>
<hostnames><hostname name="www.example.com" type="user"/></hostnames><ports>
<port protocol="tcp" portid="443"><state state="open"/><service name="http" product="nginx"/></port>
</ports></host></nmaprun>"""
KATANA_OUTPUT = json.dumps({"request": {"method": "GET", "endpoint": "https://www.example.com/login"},
                            "response": {"status_code": 200}})


def ok(stdout):
    return CommandResult(args=[], returncode=0, stdout=stdout)


ALL_TOOLS = {"subfinder": ok(SUBFINDER_OUTPUT), "dnsx": ok(DNSX_OUTPUT), "httpx": ok(HTTPX_OUTPUT),
             "naabu": ok(NAABU_OUTPUT), "nmap": ok(NMAP_XML), "katana": ok(KATANA_OUTPUT),
             "nuclei": ok(NUCLEI_OUTPUT)}
ALL_INSTALLED = ("subfinder", "dnsx", "httpx", "naabu", "nmap", "katana", "nuclei")


@pytest.fixture
def fake_tools(monkeypatch):
    """Mock tools. Pass tool name -> CommandResult; every call is recorded."""
    calls = []

    def install(results: dict, installed=ALL_INSTALLED):
        monkeypatch.setattr(runner, "is_installed", lambda tool: tool in installed)

        def fake_run(args, timeout, input_text=None):
            calls.append({"args": args, "timeout": timeout, "input": input_text})
            return results[args[0]]

        monkeypatch.setattr(runner, "run_command", fake_run)
        return calls

    return install


# --- JSONL parsing ---------------------------------------------------------------------

def test_parse_output_collects_finding_fields():
    findings = {(f.template_id, f.evidence.split(";")[0]): f for f in parse_output(NUCLEI_OUTPUT, ALLOWED).findings}
    csp = findings[("http-missing-security-headers", "matcher=content-security-policy")]
    assert csp.title == "HTTP Missing Security Headers" and csp.host == "www.example.com"
    assert csp.matched_at == "https://www.example.com" and csp.source == "nuclei"
    assert csp.description == "Searches for missing HTTP security headers."      # whitespace collapsed
    git = next(f for f in findings.values() if f.template_id == "git-config")
    assert git.remediation == "Block access to the .git folder."
    assert git.matched_at == "https://www.example.com/.git/config"


def test_parse_output_handles_ssl_host_port():
    tls = next(f for f in parse_output(NUCLEI_OUTPUT, ALLOWED).findings if f.template_id == "weak-cipher-suites")
    assert tls.host == "www.example.com" and tls.matched_at == "www.example.com:443"


def test_parse_output_counts_invalid_lines():
    # missing host, missing template id, non-JSON text
    assert parse_output(NUCLEI_OUTPUT, ALLOWED).skipped_lines == 3


def test_parse_output_empty():
    result = parse_output("")
    assert result.findings == [] and result.skipped_lines == 0 and result.out_of_scope == 0


def test_long_text_is_shortened():
    finding = parse_output(nline("x", "https://www.example.com", description="a" * 2000)).findings[0]
    assert len(finding.description) == nuclei_module.MAX_TEXT and finding.description.endswith("...")


def test_findings_are_truncated(monkeypatch):
    monkeypatch.setattr(nuclei_module, "MAX_FINDINGS", 2)
    text = "\n".join(nline(f"t{i}", "https://www.example.com") for i in range(5))
    result = parse_output(text)
    assert len(result.findings) == 2 and result.truncated == 3


# --- Severity handling -----------------------------------------------------------------

@pytest.mark.parametrize("raw, expected", [
    ("critical", "critical"), ("HIGH", "high"), (" Medium ", "medium"), ("low", "low"), ("info", "info"),
    ("unknown", "unknown"), ("banana", "unknown"), ("", "unknown"), (None, "unknown"),
])
def test_normalize_severity(raw, expected):
    assert normalize_severity(raw) == expected


def test_findings_sorted_most_severe_first():
    severities = [f.severity for f in parse_output(NUCLEI_OUTPUT, ALLOWED).findings]
    assert severities == ["medium", "low", "info", "info", "unknown"]


def test_summary_counts_findings_by_severity(fake_tools):
    fake_tools(ALL_TOOLS)
    by_severity = run_active_scan("example.com", authorized=True).summary()["findings_by_severity"]
    assert by_severity == {"critical": 0, "high": 0, "medium": 1, "low": 1, "info": 2, "unknown": 1}


# --- Duplicate removal ------------------------------------------------------------------

def test_duplicate_findings_are_removed():
    findings = parse_output(NUCLEI_OUTPUT, ALLOWED).findings
    keys = [(f.template_id, f.evidence) for f in findings]
    assert len(keys) == len(set(keys)) == 5
    headers = [f for f in findings if f.template_id == "http-missing-security-headers"]
    assert sorted(f.evidence.split(";")[0] for f in headers) == [
        "matcher=content-security-policy", "matcher=strict-transport-security"]


# --- Adapter behaviour: missing tool, timeout, failure ----------------------------------

def test_run_nuclei_sends_unique_urls_on_stdin(fake_tools):
    calls = fake_tools({"nuclei": ok(NUCLEI_OUTPUT)})
    result = run_nuclei(["https://www.example.com", "https://www.example.com", "mailto:x@example.com"], timeout=90)
    assert calls[0]["input"] == "https://www.example.com\n" and calls[0]["timeout"] == 90
    assert calls[0]["args"] == build_command()
    assert len(result.findings) == 5 and result.out_of_scope == 1


def test_run_nuclei_without_urls_does_not_run(fake_tools):
    calls = fake_tools({})
    assert run_nuclei([]).findings == [] and calls == []


def test_missing_nuclei(fake_tools):
    calls = fake_tools({}, installed=("subfinder", "dnsx", "httpx", "naabu", "nmap", "katana"))
    with pytest.raises(NucleiError, match="Nuclei is not installed"):
        run_nuclei(["https://www.example.com"])
    assert calls == []


def test_nuclei_timeout(fake_tools):
    fake_tools({"nuclei": CommandResult(args=[], timed_out=True, error="timed out")})
    with pytest.raises(NucleiError, match="timed out after 9"):
        run_nuclei(["https://www.example.com"], timeout=9)


def test_nuclei_nonzero_exit(fake_tools):
    fake_tools({"nuclei": CommandResult(args=[], returncode=1, stderr="no templates provided for scan")})
    with pytest.raises(NucleiError, match="exit code 1: no templates provided for scan"):
        run_nuclei(["https://www.example.com"])


def test_nuclei_start_error(fake_tools):
    fake_tools({"nuclei": CommandResult(args=[], error="Could not run 'nuclei': permission denied")})
    with pytest.raises(NucleiError, match="permission denied"):
        run_nuclei(["https://www.example.com"])


def test_nuclei_completely_invalid_output_is_an_error(fake_tools):
    fake_tools({"nuclei": ok("garbage\n{not json}\n")})
    with pytest.raises(NucleiError, match="could not be parsed"):
        run_nuclei(["https://www.example.com"])


def test_nuclei_no_matches_is_not_an_error(fake_tools):
    fake_tools({"nuclei": ok("")})
    assert run_nuclei(["https://www.example.com"]).findings == []


def test_cli_missing_nuclei_stops_without_report(fake_tools, tmp_path, capsys):
    fake_tools(ALL_TOOLS, installed=ALL_INSTALLED[:-1])
    code = main(["scan", "--target", "example.com", "--mode", "active", "--use-tools",
                 "--authorized", "--out", str(tmp_path)])
    assert code == 4 and "Nuclei is not installed" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []


def test_cli_nuclei_timeout_stops_without_report(fake_tools, tmp_path, capsys):
    fake_tools(dict(ALL_TOOLS, nuclei=CommandResult(args=[], timed_out=True, error="timed out")))
    code = main(["scan", "--target", "example.com", "--mode", "active", "--use-tools",
                 "--authorized", "--timeout", "30", "--out", str(tmp_path)])
    assert code == 4 and "Nuclei timed out after 30" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []


# --- Safe-template selection ---------------------------------------------------------------

def test_safe_template_categories_are_explicit():
    assert list(SAFE_TEMPLATE_CATEGORIES) == [
        "Misconfiguration", "Security headers", "SSL/TLS", "Public exposure", "Technology detection"]
    assert template_paths()[:2] == ["http/misconfiguration/",
                                    "http/misconfiguration/http-missing-security-headers.yaml"]
    assert len(template_paths()) == len(set(template_paths()))


def test_command_only_loads_allowlisted_templates():
    cmd = build_command()
    loaded = [cmd[i + 1] for i, arg in enumerate(cmd) if arg == "-t"]
    assert loaded == template_paths()
    assert {"http/misconfiguration/", "ssl/", "http/exposures/", "http/technologies/"} <= set(loaded)
    for risky_path in ("http/cves/", "http/vulnerabilities/", "http/default-logins/", "http/fuzzing/",
                       "dast/", "code/", "headless/", "javascript/", "network/", "http/takeovers/"):
        assert not any(path.startswith(risky_path) for path in loaded)
    assert cmd[cmd.index("-pt") + 1] == "http,ssl"


def test_command_excludes_dangerous_tags_and_templates():
    cmd = build_command()
    tags = cmd[cmd.index("-etags") + 1].split(",")
    for tag in ("dos", "fuzz", "bruteforce", "intrusive", "default-login", "rce", "sqli", "oast", "cve"):
        assert tag in tags
    assert tags == EXCLUDED_TAGS
    ids = cmd[cmd.index("-eid") + 1].split(",")
    assert ids == list(EXCLUDED_TEMPLATE_IDS)
    assert {"nacos-create-user", "unauthenticated-varnish-cache-purge", "zip-backup-files"} <= set(ids)


def test_command_is_conservative():
    cmd = build_command()
    assert cmd[0] == "nuclei" and "-jsonl" in cmd and "-silent" in cmd
    for flag in ("-ni", "-nh", "-dr", "-duc", "-or"):
        assert flag in cmd
    assert cmd[cmd.index("-rl") + 1] == "20"
    assert cmd[cmd.index("-c") + 1] == "10" and cmd[cmd.index("-bs") + 1] == "5"
    assert cmd[cmd.index("-timeout") + 1] == "10" and cmd[cmd.index("-retries") + 1] == "1"
    for risky in ("-dast", "-fuzz", "-headless", "-code", "-as", "-automatic-scan", "-pd", "-dashboard",
                  "-itags", "-it", "-up", "-ut", "-fr", "-esc", "-file", "-lfa", "-u", "-target"):
        assert risky not in cmd


# --- Scope protection -------------------------------------------------------------------

def test_parse_output_drops_hosts_not_scanned():
    result = parse_output(NUCLEI_OUTPUT, ALLOWED)
    assert not any(f.host.endswith("other-site.net") for f in result.findings)
    assert result.out_of_scope == 1


def test_active_scan_sends_only_live_in_scope_urls(fake_tools):
    httpx = "\n".join([HTTPX_OUTPUT, json.dumps({"url": "https://cdn.other-site.net", "status_code": 200})])
    calls = fake_tools(dict(ALL_TOOLS, httpx=ok(httpx)))
    result = run_active_scan("example.com", authorized=True)
    nuclei_call = next(c for c in calls if c["args"][0] == "nuclei")
    # api.example.com resolved but had no live web service; dev.example.com did not resolve.
    assert nuclei_call["input"] == "https://www.example.com\n"
    assert any("Dropped 1 Nuclei findings" in w for w in result.warnings)


def test_active_workflow_skips_nuclei_without_live_urls(fake_tools):
    calls = fake_tools(dict(ALL_TOOLS, httpx=ok("")))
    result = run_active_scan("example.com", authorized=True)
    assert "nuclei" not in [c["args"][0] for c in calls]
    assert any("Nuclei was skipped" in w for w in result.warnings)
    assert result.findings == []


# --- Authorization protection ---------------------------------------------------------------

def test_active_scan_requires_authorization_before_any_tool(fake_tools):
    calls = fake_tools(ALL_TOOLS)
    with pytest.raises(AuthorizationError):
        run_active_scan("example.com", authorized=False)
    assert calls == []


def test_cli_blocks_active_use_tools_without_authorized(fake_tools, tmp_path, capsys):
    calls = fake_tools(ALL_TOOLS)
    code = main(["scan", "--target", "example.com", "--mode", "active", "--use-tools", "--out", str(tmp_path)])
    assert code == 3 and "--authorized" in capsys.readouterr().err
    assert calls == [] and list(tmp_path.iterdir()) == []


def test_cli_active_without_use_tools_never_runs_nuclei(fake_tools, tmp_path):
    calls = fake_tools(ALL_TOOLS)
    code = main(["scan", "--target", "example.com", "--mode", "active", "--authorized", "--out", str(tmp_path)])
    assert code == 0 and calls == []          # sample data only


# --- Complete active workflow ----------------------------------------------------------------

def test_complete_active_workflow(fake_tools):
    calls = fake_tools(ALL_TOOLS)
    result = run_active_scan("example.com", authorized=True, timeout=120)

    assert [c["args"][0] for c in calls] == ["subfinder", "dnsx", "httpx", "naabu", "nmap", "katana", "nuclei"]
    assert all(c["timeout"] == 120 for c in calls if c["args"][0] == "nuclei")
    assert result.mode == "active" and result.authorized and result.data_source == "tools"
    assert result.open_ports[0].product == "nginx" and len(result.endpoints) == 1
    assert len(result.findings) == 5 and result.summary()["findings"] == 5
    assert all(f.source == "nuclei" and f.template_id for f in result.findings)
    assert any("Skipped 3 Nuclei output lines" in w for w in result.warnings)
    assert not any("not integrated" in w for w in result.warnings)


def test_active_workflow_with_no_nuclei_matches(fake_tools):
    fake_tools(dict(ALL_TOOLS, nuclei=ok("")))
    result = run_active_scan("example.com", authorized=True)
    assert result.findings == []
    assert any("matched nothing on 1 live URLs" in w for w in result.warnings)


# --- Report and dashboard output --------------------------------------------------------------

def run_cli_scan(fake_tools, tmp_path, tools=ALL_TOOLS):
    fake_tools(tools)
    code = main(["scan", "--target", "example.com", "--mode", "active", "--use-tools",
                 "--authorized", "--out", str(tmp_path)])
    assert code == 0
    return tmp_path


def test_json_report_contains_findings(fake_tools, tmp_path):
    run_cli_scan(fake_tools, tmp_path)
    data = json.loads(next(tmp_path.glob("*.json")).read_text())
    assert data["summary"]["findings"] == 5 and data["summary"]["findings_by_severity"]["medium"] == 1
    git = next(f for f in data["findings"] if f["template_id"] == "git-config")
    assert git["severity"] == "medium" and git["matched_at"] == "https://www.example.com/.git/config"
    assert git["remediation"] == "Block access to the .git folder." and "description" not in git


def test_csv_report_contains_findings(fake_tools, tmp_path):
    run_cli_scan(fake_tools, tmp_path)
    rows = [r for r in csv.DictReader(next(tmp_path.glob("*.csv")).open()) if r["type"] == "finding"]
    assert len(rows) == 5 and all(r["source"] == "nuclei" for r in rows)
    git = next(r for r in rows if r["value"] == "Git Config Exposure")
    assert git["details"].startswith("[medium] www.example.com - matched at https://www.example.com/.git/config")
    assert "template=git-config" in git["details"] and "remediation=Block access" in git["details"]


def test_html_report_contains_findings(fake_tools, tmp_path):
    run_cli_scan(fake_tools, tmp_path)
    html = next(tmp_path.glob("*.html")).read_text()
    for text in ("<th>Template</th>", "<th>Matched at</th>", "<th>Remediation</th>", "git-config",
                 "Block access to the .git folder.", "Weak Cipher Suites"):
        assert text in html
    assert "SAMPLE DATA" not in html


def test_html_escapes_finding_text(fake_tools, tmp_path):
    hostile = nline("xss-probe", "https://www.example.com/?q=<script>alert(1)</script>",
                    name="<b>bad</b>", remediation="<img src=x onerror=alert(1)>")
    run_cli_scan(fake_tools, tmp_path, dict(ALL_TOOLS, nuclei=ok(hostile)))
    html = next(tmp_path.glob("*.html")).read_text()
    assert "<script>alert(1)</script>" not in html and "<img src=x" not in html and "<b>bad</b>" not in html
    assert "&lt;script&gt;" in html


def test_demo_reports_keep_original_finding_shape():
    from reconflow.demo_data import build_scan_result
    from reconflow.reporting import csv_rows, render_html

    result = build_scan_result("example.com", "active", authorized=True)
    findings = result.to_dict()["findings"]
    assert len(findings) == 5
    assert all(set(f) == {"title", "severity", "host", "evidence", "source"} for f in findings)
    assert "<th>Template</th>" not in render_html(result)
    assert not any("template=" in r["details"] for r in csv_rows(result) if r["type"] == "finding")


def run_dashboard(monkeypatch, reports_dir):
    from streamlit.testing.v1 import AppTest

    monkeypatch.setenv("RECONFLOW_REPORTS_DIR", str(reports_dir))
    app = AppTest.from_file(str(DASHBOARD), default_timeout=30)
    app.run()
    assert not app.exception
    return app


def test_dashboard_shows_nuclei_findings(fake_tools, tmp_path, monkeypatch):
    run_cli_scan(fake_tools, tmp_path)
    app = run_dashboard(monkeypatch, tmp_path)
    findings = app.dataframe[-1].value
    assert list(findings.columns) == ["severity", "title", "host", "template_id", "matched_at", "evidence",
                                      "description", "remediation", "source"]
    assert len(findings) == 5 and "git-config" in set(findings["template_id"])
    assert any("Nuclei safe templates" in c.value and "medium: 1" in c.value for c in app.caption)


def test_dashboard_demo_findings_unchanged(tmp_path, monkeypatch):
    from reconflow.demo_data import build_scan_result
    from reconflow.reporting import write_reports

    write_reports(build_scan_result("example.com", "active", authorized=True), tmp_path)
    app = run_dashboard(monkeypatch, tmp_path)
    findings = app.dataframe[-1].value
    assert list(findings.columns) == ["title", "severity", "host", "evidence", "source"] and len(findings) == 5
    assert not any("Nuclei safe templates" in c.value for c in app.caption)
