"""HTTPX and full Subfinder → DNSX → HTTPX workflow tests. All tools are mocked; no real scans."""

import csv
import json

import pytest

from reconflow import runner
from reconflow.cli import main
from reconflow.discovery_scan import run_discovery_scan
from reconflow.httpx_probe import HttpxError, build_command, parse_output, run_httpx
from reconflow.runner import CommandResult
from reconflow.scope import AuthorizationError


def line(**record):
    return json.dumps(record)


HTTPX_OUTPUT = "\n".join([
    line(url="https://www.example.com", input="www.example.com", status_code=200, title="Welcome",
         webserver="nginx", tech=["Nginx", "React", "Nginx"], content_length=5120),
    line(url="https://WWW.example.com/", status_code=200, title="Duplicate"),          # duplicate URL
    line(url="https://api.example.com", status_code=301, title="", webserver="nginx",
         content_length=0, location="https://api.example.com/v1/"),
    line(url="http://dev.example.com", failed=True),                                     # failed probe
    line(url="https://evil.other-site.net", status_code=200, title="out of scope"),      # not requested
    line(url="ftp://www.example.com", status_code=200),                                  # bad scheme
    line(url="https://mail.example.com"),                                                # no status
    "this is not json",
    "[1, 2, 3]",
    "",
])

SUBFINDER_OUTPUT = "www.example.com\napi.example.com\ndev.example.com\ncdn.other-site.net\n"
DNSX_OUTPUT = "\n".join([
    line(host="www.example.com", a=["192.0.2.10"]),
    line(host="api.example.com", a=["198.51.100.20"]),
])  # dev.example.com does not resolve


@pytest.fixture
def fake_tools(monkeypatch):
    """Mock tools. Pass tool name -> CommandResult; every call is recorded."""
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


ALLOWED = {"www.example.com", "api.example.com", "dev.example.com"}


# --- JSON parsing, de-duplication and invalid output -------------------------------

def test_parse_output_collects_http_fields():
    hosts = {h.url: h for h in parse_output(HTTPX_OUTPUT, ALLOWED).live_hosts}
    www = hosts["https://www.example.com"]
    assert (www.status_code, www.title, www.server, www.content_length) == (200, "Welcome", "nginx", 5120)
    assert www.technologies == ["Nginx", "React"] and www.source == "httpx"
    api = hosts["https://api.example.com"]
    assert api.status_code == 301 and api.location == "https://api.example.com/v1/" and api.content_length == 0


def test_parse_output_removes_duplicates():
    urls = [h.url for h in parse_output(HTTPX_OUTPUT, ALLOWED).live_hosts]
    assert urls == ["https://api.example.com", "https://www.example.com"]


def test_parse_output_drops_failed_and_out_of_scope():
    urls = [h.url for h in parse_output(HTTPX_OUTPUT, ALLOWED).live_hosts]
    assert "http://dev.example.com" not in urls
    assert not any("other-site.net" in u for u in urls)


def test_parse_output_counts_invalid_lines():
    # bad scheme, missing status, non-JSON text, JSON that is not an object
    assert parse_output(HTTPX_OUTPUT, ALLOWED).skipped_lines == 4


def test_parse_output_empty():
    result = parse_output("")
    assert result.live_hosts == [] and result.skipped_lines == 0


def test_build_command_uses_json_and_limits():
    cmd = build_command()
    assert cmd[0] == "httpx" and "-json" in cmd
    for flag in ("-sc", "-title", "-td", "-server", "-cl", "-location"):
        assert flag in cmd
    assert cmd[cmd.index("-rl") + 1] == "50" and cmd[cmd.index("-timeout") + 1] == "10"
    assert "-fr" not in cmd and "-follow-redirects" not in cmd


# --- Adapter behaviour ----------------------------------------------------------------

def test_run_httpx_sends_unique_hosts_on_stdin(fake_tools):
    calls = fake_tools({"httpx": ok(HTTPX_OUTPUT)})
    result = run_httpx(["www.example.com", "WWW.example.com", "api.example.com"], timeout=40)
    assert calls[0]["input"] == "api.example.com\nwww.example.com\n" and calls[0]["timeout"] == 40
    assert len(result.live_hosts) == 2


def test_run_httpx_empty_input_does_not_run(fake_tools):
    calls = fake_tools({})
    assert run_httpx([]).live_hosts == [] and calls == []


def test_missing_httpx(fake_tools):
    calls = fake_tools({}, installed=("subfinder", "dnsx"))
    with pytest.raises(HttpxError, match="HTTPX is not installed"):
        run_httpx(["www.example.com"])
    assert calls == []


def test_httpx_timeout(fake_tools):
    fake_tools({"httpx": CommandResult(args=[], timed_out=True, error="timed out")})
    with pytest.raises(HttpxError, match="timed out after 7"):
        run_httpx(["www.example.com"], timeout=7)


def test_httpx_nonzero_exit(fake_tools):
    fake_tools({"httpx": CommandResult(args=[], returncode=2, stderr="No such option: -silent")})
    with pytest.raises(HttpxError, match="exit code 2: No such option"):
        run_httpx(["www.example.com"])


def test_httpx_start_error(fake_tools):
    fake_tools({"httpx": CommandResult(args=[], error="Could not run 'httpx': permission denied")})
    with pytest.raises(HttpxError, match="permission denied"):
        run_httpx(["www.example.com"])


def test_httpx_completely_invalid_output_is_an_error(fake_tools):
    fake_tools({"httpx": ok("garbage\nmore garbage\n")})
    with pytest.raises(HttpxError, match="could not be parsed"):
        run_httpx(["www.example.com"])


def test_httpx_no_live_hosts_is_not_an_error(fake_tools):
    fake_tools({"httpx": ok(line(url="https://www.example.com", failed=True))})
    assert run_httpx(["www.example.com"]).live_hosts == []


# --- Authorization protection --------------------------------------------------------

def test_discovery_requires_authorization_before_any_tool(fake_tools):
    calls = fake_tools({"subfinder": ok(SUBFINDER_OUTPUT), "dnsx": ok(DNSX_OUTPUT), "httpx": ok(HTTPX_OUTPUT)})
    with pytest.raises(AuthorizationError):
        run_discovery_scan("example.com", authorized=False)
    assert calls == []


def test_cli_blocks_unauthorized_discovery(fake_tools, tmp_path, capsys):
    calls = fake_tools({"subfinder": ok(SUBFINDER_OUTPUT), "dnsx": ok(DNSX_OUTPUT), "httpx": ok(HTTPX_OUTPUT)})
    code = main(["scan", "--target", "example.com", "--mode", "discovery", "--use-tools", "--out", str(tmp_path)])
    assert code == 3 and "--authorized" in capsys.readouterr().err
    assert calls == [] and list(tmp_path.iterdir()) == []


# --- Subfinder → DNSX → HTTPX workflow -------------------------------------------------

def test_full_discovery_workflow(fake_tools):
    calls = fake_tools({"subfinder": ok(SUBFINDER_OUTPUT), "dnsx": ok(DNSX_OUTPUT), "httpx": ok(HTTPX_OUTPUT)})
    result = run_discovery_scan("example.com", authorized=True, timeout=60)

    assert [c["args"][0] for c in calls] == ["subfinder", "dnsx", "httpx"]
    assert calls[1]["input"] == "api.example.com\ndev.example.com\nwww.example.com\n"   # in-scope only
    assert calls[2]["input"] == "api.example.com\nwww.example.com\n"                    # resolved only

    assert [h.url for h in result.live_hosts] == ["https://api.example.com", "https://www.example.com"]
    assert result.technologies() == ["Nginx", "React"]
    assert result.summary()["live_hosts"] == 2 and result.summary()["technologies"] == 2
    assert result.out_of_scope == ["cdn.other-site.net"]
    assert any("Skipped 4 HTTPX output lines" in w for w in result.warnings)
    assert result.open_ports == [] and result.findings == []


def test_workflow_skips_httpx_when_nothing_resolves(fake_tools):
    calls = fake_tools({"subfinder": ok(SUBFINDER_OUTPUT), "dnsx": ok("")})
    result = run_discovery_scan("example.com", authorized=True)
    assert [c["args"][0] for c in calls] == ["subfinder", "dnsx"]
    assert any("HTTPX was skipped" in w for w in result.warnings)


def test_cli_missing_httpx_stops_without_report(fake_tools, tmp_path, capsys):
    fake_tools({"subfinder": ok(SUBFINDER_OUTPUT), "dnsx": ok(DNSX_OUTPUT)}, installed=("subfinder", "dnsx"))
    code = main(["scan", "--target", "example.com", "--mode", "discovery", "--use-tools",
                 "--authorized", "--out", str(tmp_path)])
    assert code == 4 and "HTTPX is not installed" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []


def test_cli_full_workflow_report_contains_http_data(fake_tools, tmp_path):
    fake_tools({"subfinder": ok(SUBFINDER_OUTPUT), "dnsx": ok(DNSX_OUTPUT), "httpx": ok(HTTPX_OUTPUT)})
    code = main(["scan", "--target", "example.com", "--mode", "discovery", "--use-tools",
                 "--authorized", "--out", str(tmp_path)])
    assert code == 0

    data = json.loads(next(tmp_path.glob("*.json")).read_text())
    hosts = {h["url"]: h for h in data["live_hosts"]}
    assert hosts["https://www.example.com"]["content_length"] == 5120
    assert hosts["https://api.example.com"]["location"] == "https://api.example.com/v1/"
    assert data["technologies"] == ["Nginx", "React"] and data["summary"]["live_hosts"] == 2

    rows = list(csv.DictReader(next(tmp_path.glob("*.csv")).open()))
    live = [r for r in rows if r["type"] == "live_host"]
    assert len(live) == 2 and any("length=5120" in r["details"] for r in live)

    html = next(tmp_path.glob("*.html")).read_text()
    assert "Content length" in html and "https://api.example.com/v1/" in html and "SAMPLE DATA" not in html


def test_demo_reports_keep_original_shape():
    from reconflow.demo_data import build_scan_result
    from reconflow.reporting import render_html

    result = build_scan_result("example.com", "discovery", authorized=True)
    for host in result.to_dict()["live_hosts"]:
        assert "content_length" not in host and "location" not in host
    assert "Content length" not in render_html(result)
