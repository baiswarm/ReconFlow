"""DNSX and Subfinder → DNSX workflow tests. All tools are mocked; no real scans are performed."""

import json

import pytest

from reconflow import runner
from reconflow.cli import main
from reconflow.discovery_scan import run_discovery_scan
from reconflow.dnsx import DnsxError, build_command, parse_output, run_dnsx
from reconflow.runner import CommandResult
from reconflow.scope import AuthorizationError

DNSX_OUTPUT = "\n".join([
    json.dumps({"host": "www.example.com", "a": ["192.0.2.10"], "aaaa": ["2001:db8::10"]}),
    json.dumps({"host": "WWW.example.com.", "a": ["192.0.2.10", "192.0.2.11"]}),    # duplicate host
    json.dumps({"host": "api.example.com", "a": ["198.51.100.20", "198.51.100.20"]}),  # duplicate IP
    json.dumps({"host": "nxdomain.example.com"}),                                    # no answers
    json.dumps({"host": "bad.example.com", "a": ["not-an-ip"]}),                     # invalid IP
    "[INF] some log line",
    "",
])

SUBFINDER_OUTPUT = "www.example.com\napi.example.com\ndev.example.com\ncdn.other-site.net\n"


@pytest.fixture
def fake_tools(monkeypatch):
    """Mock both tools. Pass a dict of tool name -> CommandResult; record every call."""
    calls = []

    def install(results: dict, installed=("subfinder", "dnsx", "httpx")):
        monkeypatch.setattr(runner, "is_installed", lambda tool: tool in installed)

        def fake_run(args, timeout, input_text=None):
            calls.append({"args": args, "timeout": timeout, "input": input_text})
            return results[args[0]]

        monkeypatch.setattr(runner, "run_command", fake_run)
        return calls

    return install


def ok(stdout):
    return CommandResult(args=[], returncode=0, stdout=stdout)


# --- Parsing and de-duplication ---------------------------------------------------

def test_parse_output_maps_hosts_to_ips():
    resolved = parse_output(DNSX_OUTPUT)
    assert resolved["api.example.com"] == ["198.51.100.20"]
    assert "2001:db8::10" in resolved["www.example.com"]


def test_parse_output_removes_duplicates_and_bad_records():
    resolved = parse_output(DNSX_OUTPUT)
    assert list(resolved) == ["api.example.com", "www.example.com"]   # one entry per host
    assert resolved["www.example.com"] == ["192.0.2.10", "192.0.2.11", "2001:db8::10"]
    assert "nxdomain.example.com" not in resolved and "bad.example.com" not in resolved


def test_parse_output_empty():
    assert parse_output("") == {}


def test_build_command_has_limits_and_no_shell_string():
    cmd = build_command()
    assert cmd[0] == "dnsx" and "-json" in cmd and "-silent" in cmd
    assert cmd[cmd.index("-rl") + 1] == "100" and cmd[cmd.index("-retry") + 1] == "2"


# --- Adapter behaviour ----------------------------------------------------------------

def test_run_dnsx_sends_unique_hosts_on_stdin(fake_tools):
    calls = fake_tools({"dnsx": ok(DNSX_OUTPUT)})
    resolved = run_dnsx(["www.example.com", "WWW.example.com", "api.example.com"], timeout=20)
    assert calls[0]["input"] == "api.example.com\nwww.example.com\n"
    assert calls[0]["timeout"] == 20
    assert set(resolved) == {"www.example.com", "api.example.com"}


def test_run_dnsx_ignores_hosts_not_requested(fake_tools):
    fake_tools({"dnsx": ok(DNSX_OUTPUT)})
    assert set(run_dnsx(["api.example.com"])) == {"api.example.com"}


def test_run_dnsx_empty_input_does_not_run(fake_tools):
    calls = fake_tools({})
    assert run_dnsx([]) == {} and calls == []


def test_missing_dnsx(fake_tools):
    calls = fake_tools({}, installed=("subfinder",))
    with pytest.raises(DnsxError, match="DNSX is not installed"):
        run_dnsx(["www.example.com"])
    assert calls == []


def test_dnsx_timeout(fake_tools):
    fake_tools({"dnsx": CommandResult(args=[], timed_out=True, error="timed out")})
    with pytest.raises(DnsxError, match="timed out after 5"):
        run_dnsx(["www.example.com"], timeout=5)


def test_dnsx_nonzero_exit(fake_tools):
    fake_tools({"dnsx": CommandResult(args=[], returncode=1, stderr="could not read resolvers")})
    with pytest.raises(DnsxError, match="exit code 1: could not read resolvers"):
        run_dnsx(["www.example.com"])


def test_dnsx_start_error(fake_tools):
    fake_tools({"dnsx": CommandResult(args=[], error="Could not run 'dnsx': permission denied")})
    with pytest.raises(DnsxError, match="permission denied"):
        run_dnsx(["www.example.com"])


# --- Authorization protection --------------------------------------------------------

def test_discovery_scan_requires_authorization(fake_tools):
    calls = fake_tools({"subfinder": ok(SUBFINDER_OUTPUT), "dnsx": ok(DNSX_OUTPUT)})
    with pytest.raises(AuthorizationError):
        run_discovery_scan("example.com", authorized=False)
    assert calls == []          # no tool ran


def test_cli_discovery_use_tools_without_authorized_is_blocked(fake_tools, tmp_path, capsys):
    calls = fake_tools({"subfinder": ok(SUBFINDER_OUTPUT), "dnsx": ok(DNSX_OUTPUT)})
    code = main(["scan", "--target", "example.com", "--mode", "discovery", "--use-tools", "--out", str(tmp_path)])
    assert code == 3
    assert "--authorized" in capsys.readouterr().err
    assert calls == [] and list(tmp_path.iterdir()) == []


# --- Subfinder → DNSX workflow ---------------------------------------------------------

def test_workflow_subfinder_to_dnsx(fake_tools):
    calls = fake_tools({"subfinder": ok(SUBFINDER_OUTPUT), "dnsx": ok(DNSX_OUTPUT), "httpx": ok("")})
    result = run_discovery_scan("example.com", authorized=True, timeout=60)

    assert [c["args"][0] for c in calls][:2] == ["subfinder", "dnsx"]
    # Only in-scope Subfinder results are passed to DNSX.
    assert calls[1]["input"] == "api.example.com\ndev.example.com\nwww.example.com\n"

    by_name = {s.name: s for s in result.subdomains}
    assert result.mode == "discovery" and result.authorized and result.data_source == "tools"
    assert by_name["api.example.com"].ips == ["198.51.100.20"]
    assert by_name["api.example.com"].source == "subfinder+dnsx"
    assert by_name["dev.example.com"].ips == [] and by_name["dev.example.com"].source == "subfinder"
    assert result.out_of_scope == ["cdn.other-site.net"]
    assert any("could not resolve 1 of 3" in w for w in result.warnings)
    assert any("HTTPX found no live" in w for w in result.warnings)
    assert result.live_hosts == [] and result.open_ports == []


def test_workflow_skips_dnsx_when_no_subdomains(fake_tools):
    calls = fake_tools({"subfinder": ok("")})
    result = run_discovery_scan("example.com", authorized=True)
    assert [c["args"][0] for c in calls] == ["subfinder"]
    assert any("DNSX was skipped" in w for w in result.warnings)


def test_workflow_stops_if_subfinder_fails(fake_tools, tmp_path, capsys):
    calls = fake_tools({"subfinder": CommandResult(args=[], returncode=2, stderr="boom")})
    code = main(["scan", "--target", "example.com", "--mode", "discovery", "--use-tools",
                 "--authorized", "--out", str(tmp_path)])
    assert code == 4 and "Subfinder failed" in capsys.readouterr().err
    assert [c["args"][0] for c in calls] == ["subfinder"]
    assert list(tmp_path.iterdir()) == []


def test_cli_discovery_missing_dnsx_reports_error(fake_tools, tmp_path, capsys):
    fake_tools({"subfinder": ok(SUBFINDER_OUTPUT)}, installed=("subfinder",))
    code = main(["scan", "--target", "example.com", "--mode", "discovery", "--use-tools",
                 "--authorized", "--out", str(tmp_path)])
    assert code == 4 and "DNSX is not installed" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []


def test_cli_discovery_use_tools_writes_report(fake_tools, tmp_path):
    fake_tools({"subfinder": ok(SUBFINDER_OUTPUT), "dnsx": ok(DNSX_OUTPUT), "httpx": ok("")})
    code = main(["scan", "--target", "example.com", "--mode", "discovery", "--use-tools",
                 "--authorized", "--out", str(tmp_path)])
    assert code == 0
    data = json.loads(next(tmp_path.glob("*.json")).read_text())
    assert data["mode"] == "discovery" and data["data_source"] == "tools"
    ips = {s["name"]: s["ips"] for s in data["subdomains"]}
    assert ips["www.example.com"] == ["192.0.2.10", "192.0.2.11", "2001:db8::10"]
    assert "SAMPLE DATA" not in next(tmp_path.glob("*.html")).read_text()
