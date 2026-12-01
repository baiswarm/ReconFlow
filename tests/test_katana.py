"""Katana and complete active workflow tests. All tools are mocked; no real crawling is performed."""

import csv
import json

import pytest

from reconflow import katana as katana_module
from reconflow import runner
from reconflow.active_scan import run_active_scan
from reconflow.cli import main
from reconflow.katana import KatanaError, build_command, normalize_url, parse_output, run_katana
from reconflow.runner import CommandResult
from reconflow.scope import AuthorizationError


def kline(endpoint, method="GET", source="", status=None):
    record = {"timestamp": "2026-11-29T00:00:00Z",
              "request": {"method": method, "endpoint": endpoint, "tag": "a", "attribute": "href", "source": source}}
    if status is not None:
        record["response"] = {"status_code": status, "headers": {}}
    return json.dumps(record)


KATANA_OUTPUT = "\n".join([
    kline("https://www.example.com/", status=200),
    kline("https://www.example.com/login", source="https://www.example.com/", status=200),
    kline("https://WWW.example.com/login#top", source="https://www.example.com/about"),   # duplicate
    kline("https://www.example.com/search?q=1", source="https://www.example.com/", status=200),
    kline("https://www.example.com/api/v1/users", method="POST", source="https://www.example.com/app.js"),
    kline("https://www.example.com/api/v1/users", method="GET", status=401),               # different method
    kline("https://evil.other-site.net/track", source="https://www.example.com/"),        # out of scope
    kline("https://api.example.com/docs", source="https://www.example.com/"),             # not a crawled host
    kline("mailto:security@example.com", source="https://www.example.com/"),              # not HTTP(S)
    json.dumps({"timestamp": "x"}),                                                       # no request
    "not json",
    "",
])

SUBFINDER_OUTPUT = "www.example.com\napi.example.com\ndev.example.com\ncdn.other-site.net\n"
DNSX_OUTPUT = "\n".join([
    json.dumps({"host": "www.example.com", "a": ["192.0.2.10"]}),
    json.dumps({"host": "api.example.com", "a": ["198.51.100.20"]}),
])
HTTPX_OUTPUT = "\n".join([
    json.dumps({"url": "https://www.example.com", "status_code": 200, "title": "Welcome",
                "webserver": "nginx", "tech": ["Nginx"]}),
])  # api.example.com resolves but has no live web service
NAABU_OUTPUT = json.dumps({"host": "www.example.com", "ip": "192.0.2.10", "port": 443, "protocol": "tcp"})
NMAP_XML = """<?xml version="1.0"?><nmaprun><host><address addr="192.0.2.10" addrtype="ipv4"/>
<hostnames><hostname name="www.example.com" type="user"/></hostnames><ports>
<port protocol="tcp" portid="443"><state state="open"/><service name="http" product="nginx"/></port>
</ports></host></nmaprun>"""


def ok(stdout):
    return CommandResult(args=[], returncode=0, stdout=stdout)


ALL_TOOLS = {"subfinder": ok(SUBFINDER_OUTPUT), "dnsx": ok(DNSX_OUTPUT), "httpx": ok(HTTPX_OUTPUT),
             "naabu": ok(NAABU_OUTPUT), "nmap": ok(NMAP_XML), "katana": ok(KATANA_OUTPUT),
             "nuclei": ok("")}
ALLOWED = {"www.example.com"}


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


# --- Output parsing and duplicate removal --------------------------------------------

def test_parse_output_extracts_endpoints():
    endpoints = {(e.method, e.url): e for e in parse_output(KATANA_OUTPUT, ALLOWED).endpoints}
    login = endpoints[("GET", "https://www.example.com/login")]
    assert login.status_code == 200 and login.found_on == "https://www.example.com/" and login.source == "katana"
    assert ("GET", "https://www.example.com/search?q=1") in endpoints
    assert endpoints[("GET", "https://www.example.com/api/v1/users")].status_code == 401
    assert endpoints[("POST", "https://www.example.com/api/v1/users")].status_code is None


def test_parse_output_removes_duplicate_endpoints():
    endpoints = parse_output(KATANA_OUTPUT, ALLOWED).endpoints
    keys = [(e.method, e.url) for e in endpoints]
    assert len(keys) == len(set(keys))
    assert sum(1 for e in endpoints if e.url == "https://www.example.com/login") == 1   # fragment/case ignored
    assert len(endpoints) == 5


def test_parse_output_counts_invalid_lines():
    # mailto link, record without request, non-JSON text
    assert parse_output(KATANA_OUTPUT, ALLOWED).skipped_lines == 3


def test_parse_output_limits_number_of_endpoints(monkeypatch):
    monkeypatch.setattr(katana_module, "MAX_ENDPOINTS", 2)
    result = parse_output(KATANA_OUTPUT, ALLOWED)
    assert len(result.endpoints) == 2 and result.truncated == 3


def test_parse_output_empty():
    result = parse_output("")
    assert result.endpoints == [] and result.skipped_lines == 0


def test_normalize_url():
    assert normalize_url("HTTPS://WWW.Example.com#x") == "https://www.example.com/"
    assert normalize_url("https://www.example.com/a?b=1#c") == "https://www.example.com/a?b=1"
    assert normalize_url("javascript:void(0)") is None


def test_build_command_is_shallow_and_read_only():
    cmd = build_command()
    assert cmd[0] == "katana" and "-jsonl" in cmd
    assert cmd[cmd.index("-d") + 1] == "2"
    assert cmd[cmd.index("-fs") + 1] == "fqdn"
    assert cmd[cmd.index("-rl") + 1] == "20" and cmd[cmd.index("-c") + 1] == "5"
    for forbidden in ("-aff", "-automatic-form-fill", "-hl", "-headless", "-ns", "-no-scope",
                      "-do", "-display-out-scope", "-jc", "-kf"):
        assert forbidden not in cmd


# --- Scope protection ---------------------------------------------------------------

def test_parse_output_drops_out_of_scope_endpoints():
    result = parse_output(KATANA_OUTPUT, ALLOWED)
    assert all(e.url.startswith("https://www.example.com/") for e in result.endpoints)
    assert result.out_of_scope == 2          # evil.other-site.net and api.example.com (not crawled)


def test_run_katana_only_crawls_given_urls(fake_tools):
    calls = fake_tools({"katana": ok(KATANA_OUTPUT)})
    result = run_katana(["https://www.example.com", "https://WWW.example.com/#top"], timeout=50)
    assert calls[0]["input"] == "https://www.example.com/\n" and calls[0]["timeout"] == 50
    assert not any("other-site.net" in e.url or "api.example.com" in e.url for e in result.endpoints)


def test_active_scan_seeds_katana_only_with_live_in_scope_urls(fake_tools):
    calls = fake_tools(ALL_TOOLS)
    run_active_scan("example.com", authorized=True)
    katana_call = next(c for c in calls if c["args"][0] == "katana")
    # api.example.com resolved but HTTPX found no live web service on it, so it is not crawled.
    assert katana_call["input"] == "https://www.example.com/\n"


# --- Adapter behaviour ----------------------------------------------------------------

def test_run_katana_no_urls_does_not_run(fake_tools):
    calls = fake_tools({})
    assert run_katana([]).endpoints == [] and run_katana(["ftp://x.example.com"]).endpoints == []
    assert calls == []


def test_missing_katana(fake_tools):
    calls = fake_tools({}, installed=("subfinder",))
    with pytest.raises(KatanaError, match="Katana is not installed"):
        run_katana(["https://www.example.com"])
    assert calls == []


def test_katana_timeout(fake_tools):
    fake_tools({"katana": CommandResult(args=[], timed_out=True, error="timed out")})
    with pytest.raises(KatanaError, match="timed out after 15"):
        run_katana(["https://www.example.com"], timeout=15)


def test_katana_nonzero_exit(fake_tools):
    fake_tools({"katana": CommandResult(args=[], returncode=1, stderr="could not execute crawling")})
    with pytest.raises(KatanaError, match="exit code 1: could not execute crawling"):
        run_katana(["https://www.example.com"])


def test_katana_start_error(fake_tools):
    fake_tools({"katana": CommandResult(args=[], error="Could not run 'katana': permission denied")})
    with pytest.raises(KatanaError, match="permission denied"):
        run_katana(["https://www.example.com"])


def test_katana_completely_invalid_output_is_an_error(fake_tools):
    fake_tools({"katana": ok("garbage\nmore garbage\n")})
    with pytest.raises(KatanaError, match="could not be parsed"):
        run_katana(["https://www.example.com"])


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


# --- Complete active workflow ----------------------------------------------------------

def test_complete_active_workflow(fake_tools):
    calls = fake_tools(ALL_TOOLS)
    result = run_active_scan("example.com", authorized=True, timeout=120)

    assert [c["args"][0] for c in calls] == ["subfinder", "dnsx", "httpx", "naabu", "nmap", "katana",
                                                "nuclei"]
    assert all(c["timeout"] == 120 for c in calls if c["args"][0] == "katana")
    assert len(result.endpoints) == 5 and result.summary()["endpoints"] == 5
    assert result.open_ports[0].product == "nginx"
    assert any("Skipped 3 Katana output lines" in w for w in result.warnings)
    assert any("Dropped 2 Katana endpoints" in w for w in result.warnings)
    assert any("Nuclei safe templates matched nothing" in w for w in result.warnings)
    assert result.findings == []


def test_active_workflow_skips_katana_without_live_urls(fake_tools):
    calls = fake_tools(dict(ALL_TOOLS, httpx=ok("")))
    result = run_active_scan("example.com", authorized=True)
    assert "katana" not in [c["args"][0] for c in calls]
    assert any("Katana was skipped" in w for w in result.warnings)
    assert result.summary()["endpoints"] == 0


def test_cli_missing_katana_stops_without_report(fake_tools, tmp_path, capsys):
    fake_tools(ALL_TOOLS, installed=("subfinder", "dnsx", "httpx", "naabu", "nmap"))
    code = main(["scan", "--target", "example.com", "--mode", "active", "--use-tools",
                 "--authorized", "--out", str(tmp_path)])
    assert code == 4 and "Katana is not installed" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []


# --- Report output ------------------------------------------------------------------

def test_reports_contain_endpoints(fake_tools, tmp_path):
    fake_tools(ALL_TOOLS)
    code = main(["scan", "--target", "example.com", "--mode", "active", "--use-tools",
                 "--authorized", "--out", str(tmp_path)])
    assert code == 0

    data = json.loads(next(tmp_path.glob("*.json")).read_text())
    assert data["summary"]["endpoints"] == 5
    urls = {(e["method"], e["url"]) for e in data["endpoints"]}
    assert ("POST", "https://www.example.com/api/v1/users") in urls

    rows = [r for r in csv.DictReader(next(tmp_path.glob("*.csv")).open()) if r["type"] == "endpoint"]
    assert len(rows) == 5 and all(r["source"] == "katana" for r in rows)
    login = next(r for r in rows if r["value"] == "https://www.example.com/login")
    assert login["details"] == "method=GET; status=200; found_on=https://www.example.com/"

    html = next(tmp_path.glob("*.html")).read_text()
    assert "<h2>Discovered endpoints</h2>" in html and "https://www.example.com/search?q=1" in html
    assert "<div class='muted'>Endpoints</div>" in html and "SAMPLE DATA" not in html


def test_html_escapes_endpoint_urls(fake_tools, tmp_path):
    xss = kline('https://www.example.com/"><script>alert(1)</script>', status=200)
    fake_tools(dict(ALL_TOOLS, katana=ok(xss)))
    main(["scan", "--target", "example.com", "--mode", "active", "--use-tools", "--authorized", "--out", str(tmp_path)])
    assert "<script>alert(1)</script>" not in next(tmp_path.glob("*.html")).read_text()


def test_demo_reports_have_no_endpoint_data():
    from reconflow.demo_data import build_scan_result
    from reconflow.reporting import csv_rows, render_html

    for mode in ("passive", "discovery", "active"):
        result = build_scan_result("example.com", mode, authorized=True)
        data = result.to_dict()
        assert "endpoints" not in data and "endpoints" not in data["summary"]
        assert "Discovered endpoints" not in render_html(result)
        assert not any(r["type"] == "endpoint" for r in csv_rows(result))
