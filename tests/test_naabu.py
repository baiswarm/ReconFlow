"""Naabu and full active workflow tests. All tools are mocked; no real scans are performed."""

import csv
import json

import pytest

from reconflow import runner
from reconflow.active_scan import run_active_scan
from reconflow.cli import main
from reconflow.naabu import NaabuError, build_command, parse_output, run_naabu
from reconflow.runner import CommandResult
from reconflow.scope import AuthorizationError


def line(**record):
    return json.dumps(record)


NAABU_OUTPUT = "\n".join([
    line(host="www.example.com", ip="192.0.2.10", port=443, protocol="tcp", tls=False),
    line(host="www.example.com", ip="192.0.2.10", port=80, protocol="tcp"),
    line(host="WWW.example.com", ip="192.0.2.11", port=443, protocol="tcp"),     # duplicate port (other IP)
    line(host="www.example.com", ip="192.0.2.10", port=443, protocol="tcp"),     # exact duplicate
    line(host="api.example.com", ip="198.51.100.20", port={"port": 8443}, protocol="tcp",
         service={"name": "https-alt"}),                                          # object-style port/service
    line(host="api.example.com", port=22),                                        # no ip, default protocol
    line(host="evil.other-site.net", ip="203.0.113.99", port=3389, protocol="tcp"),  # not requested
    line(host="www.example.com", ip="192.0.2.10", port=70000),                   # invalid port
    line(ip="192.0.2.10", port=25),                                               # no host
    "not json",
    "",
])

SUBFINDER_OUTPUT = "www.example.com\napi.example.com\ndev.example.com\ncdn.other-site.net\n"
DNSX_OUTPUT = "\n".join([
    line(host="www.example.com", a=["192.0.2.10"]),
    line(host="api.example.com", a=["198.51.100.20"]),
])
HTTPX_OUTPUT = line(url="https://www.example.com", status_code=200, title="Welcome", webserver="nginx",
                    tech=["Nginx"], content_length=100)

ALLOWED = {"www.example.com", "api.example.com"}


@pytest.fixture
def fake_tools(monkeypatch):
    """Mock tools. Pass tool name -> CommandResult; every call is recorded."""
    calls = []

    def install(results: dict, installed=("subfinder", "dnsx", "httpx", "naabu", "nmap", "katana",
                                         "nuclei")):
        monkeypatch.setattr(runner, "is_installed", lambda tool: tool in installed)

        def fake_run(args, timeout, input_text=None):
            calls.append({"args": args, "timeout": timeout, "input": input_text})
            return results[args[0]]

        monkeypatch.setattr(runner, "run_command", fake_run)
        return calls

    return install


def ok(stdout):
    return CommandResult(args=[], returncode=0, stdout=stdout)


ALL_TOOLS = {"subfinder": ok(SUBFINDER_OUTPUT), "dnsx": ok(DNSX_OUTPUT),
             "httpx": ok(HTTPX_OUTPUT), "naabu": ok(NAABU_OUTPUT), "nmap": ok("<nmaprun></nmaprun>"),
             "katana": ok(""), "nuclei": ok("")}


# --- JSON parsing and duplicate removal ---------------------------------------------

def test_parse_output_collects_port_data():
    ports = {(p.host, p.port): p for p in parse_output(NAABU_OUTPUT, ALLOWED).open_ports}
    www = ports[("www.example.com", 443)]
    assert (www.ip, www.protocol, www.source) == ("192.0.2.10", "tcp", "naabu")
    api = ports[("api.example.com", 8443)]
    assert api.service == "https-alt" and api.ip == "198.51.100.20"
    ssh = ports[("api.example.com", 22)]
    assert ssh.protocol == "tcp" and ssh.ip == "" and ssh.service == ""


def test_parse_output_removes_duplicate_ports():
    keys = [(p.host, p.port, p.protocol) for p in parse_output(NAABU_OUTPUT, ALLOWED).open_ports]
    assert keys == sorted(set(keys))
    assert keys.count(("www.example.com", 443, "tcp")) == 1
    assert len(keys) == 4


def test_parse_output_counts_invalid_lines():
    # invalid port, missing host, non-JSON text
    assert parse_output(NAABU_OUTPUT, ALLOWED).skipped_lines == 3


def test_parse_output_empty():
    result = parse_output("")
    assert result.open_ports == [] and result.skipped_lines == 0 and result.out_of_scope == 0


def test_build_command_is_conservative():
    cmd = build_command()
    assert cmd[0] == "naabu" and "-json" in cmd
    assert cmd[cmd.index("-s") + 1] == "c"            # TCP connect scan, no raw packets
    assert cmd[cmd.index("-tp") + 1] == "100"         # top 100 ports only
    assert cmd[cmd.index("-rate") + 1] == "100"
    assert "-ec" in cmd
    for risky in ("-p-", "full", "-sV", "-sD", "-nmap", "-nmap-cli"):
        assert risky not in cmd


# --- Scope protection --------------------------------------------------------------

def test_parse_output_drops_hosts_not_requested():
    result = parse_output(NAABU_OUTPUT, ALLOWED)
    assert not any(p.host.endswith("other-site.net") for p in result.open_ports)
    assert result.out_of_scope == 1


def test_active_scan_only_sends_resolved_in_scope_hosts(fake_tools):
    calls = fake_tools(ALL_TOOLS)
    run_active_scan("example.com", authorized=True)
    naabu_call = next(c for c in calls if c["args"][0] == "naabu")
    # dev.example.com did not resolve; cdn.other-site.net is out of scope.
    assert naabu_call["input"] == "api.example.com\nwww.example.com\n"


# --- Adapter behaviour ----------------------------------------------------------------

def test_run_naabu_sends_unique_hosts_on_stdin(fake_tools):
    calls = fake_tools({"naabu": ok(NAABU_OUTPUT)})
    result = run_naabu(["www.example.com", "WWW.example.com", "api.example.com"], timeout=90)
    assert calls[0]["input"] == "api.example.com\nwww.example.com\n" and calls[0]["timeout"] == 90
    assert len(result.open_ports) == 4


def test_run_naabu_empty_input_does_not_run(fake_tools):
    calls = fake_tools({})
    assert run_naabu([]).open_ports == [] and calls == []


def test_missing_naabu(fake_tools):
    calls = fake_tools({}, installed=("subfinder", "dnsx", "httpx"))
    with pytest.raises(NaabuError, match="Naabu is not installed"):
        run_naabu(["www.example.com"])
    assert calls == []


def test_naabu_timeout(fake_tools):
    fake_tools({"naabu": CommandResult(args=[], timed_out=True, error="timed out")})
    with pytest.raises(NaabuError, match="timed out after 9"):
        run_naabu(["www.example.com"], timeout=9)


def test_naabu_nonzero_exit(fake_tools):
    fake_tools({"naabu": CommandResult(args=[], returncode=1, stderr="could not initialize scanner")})
    with pytest.raises(NaabuError, match="exit code 1: could not initialize scanner"):
        run_naabu(["www.example.com"])


def test_naabu_start_error(fake_tools):
    fake_tools({"naabu": CommandResult(args=[], error="Could not run 'naabu': permission denied")})
    with pytest.raises(NaabuError, match="permission denied"):
        run_naabu(["www.example.com"])


def test_naabu_completely_invalid_output_is_an_error(fake_tools):
    fake_tools({"naabu": ok("garbage\n{not json}\n")})
    with pytest.raises(NaabuError, match="could not be parsed"):
        run_naabu(["www.example.com"])


def test_naabu_no_open_ports_is_not_an_error(fake_tools):
    fake_tools({"naabu": ok("")})
    assert run_naabu(["www.example.com"]).open_ports == []


# --- Authorization protection --------------------------------------------------------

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


def test_cli_active_without_use_tools_never_runs_tools(fake_tools, tmp_path):
    calls = fake_tools(ALL_TOOLS)
    code = main(["scan", "--target", "example.com", "--mode", "active", "--authorized", "--out", str(tmp_path)])
    assert code == 0 and calls == []          # sample data only


# --- Complete active workflow ----------------------------------------------------------

def test_complete_active_workflow(fake_tools):
    calls = fake_tools(ALL_TOOLS)
    result = run_active_scan("example.com", authorized=True, timeout=120)

    assert [c["args"][0] for c in calls][:4] == ["subfinder", "dnsx", "httpx", "naabu"]
    assert all(c["timeout"] == 120 for c in calls[:4])
    assert result.mode == "active" and result.authorized and result.data_source == "tools"
    assert [h.url for h in result.live_hosts] == ["https://www.example.com"]
    assert [(p.host, p.port) for p in result.open_ports] == [
        ("api.example.com", 22), ("api.example.com", 8443), ("www.example.com", 80), ("www.example.com", 443)]
    assert result.summary()["open_ports"] == 4
    assert any("Skipped 3 Naabu output lines" in w for w in result.warnings)
    assert any("Dropped 1 Naabu results" in w for w in result.warnings)
    assert any("Nmap returned no service information for 4 of 4 ports" in w for w in result.warnings)
    assert result.findings == []


def test_active_workflow_stops_if_httpx_missing(fake_tools, tmp_path, capsys):
    calls = fake_tools(ALL_TOOLS, installed=("subfinder", "dnsx", "naabu"))
    code = main(["scan", "--target", "example.com", "--mode", "active", "--use-tools",
                 "--authorized", "--out", str(tmp_path)])
    assert code == 4 and "HTTPX is not installed" in capsys.readouterr().err
    assert "naabu" not in [c["args"][0] for c in calls]
    assert list(tmp_path.iterdir()) == []


def test_cli_missing_naabu_stops_without_report(fake_tools, tmp_path, capsys):
    fake_tools(ALL_TOOLS, installed=("subfinder", "dnsx", "httpx"))
    code = main(["scan", "--target", "example.com", "--mode", "active", "--use-tools",
                 "--authorized", "--out", str(tmp_path)])
    assert code == 4 and "Naabu is not installed" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []


def test_cli_active_report_contains_ports(fake_tools, tmp_path):
    fake_tools(ALL_TOOLS)
    code = main(["scan", "--target", "example.com", "--mode", "active", "--use-tools",
                 "--authorized", "--out", str(tmp_path)])
    assert code == 0

    data = json.loads(next(tmp_path.glob("*.json")).read_text())
    assert data["mode"] == "active" and data["summary"]["open_ports"] == 4
    ports = {(p["host"], p["port"]): p for p in data["open_ports"]}
    assert ports[("www.example.com", 443)]["ip"] == "192.0.2.10"
    assert "ip" not in ports[("api.example.com", 22)]          # empty optional field omitted

    rows = [r for r in csv.DictReader(next(tmp_path.glob("*.csv")).open()) if r["type"] == "open_port"]
    assert len(rows) == 4
    assert any(r["value"] == "www.example.com:443/tcp" and "ip=192.0.2.10" in r["details"] for r in rows)

    html = next(tmp_path.glob("*.html")).read_text()
    assert "<th>IP</th>" in html and "192.0.2.10" in html and "SAMPLE DATA" not in html


def test_demo_reports_keep_original_port_shape():
    from reconflow.demo_data import build_scan_result
    from reconflow.reporting import render_html

    result = build_scan_result("example.com", "active", authorized=True)
    assert all("ip" not in p for p in result.to_dict()["open_ports"])
    assert "<th>IP</th>" not in render_html(result)
