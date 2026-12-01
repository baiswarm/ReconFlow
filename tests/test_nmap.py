"""Nmap and complete active workflow tests. All tools are mocked; no real scans are performed."""

import csv
import json

import pytest

from reconflow import runner
from reconflow.active_scan import run_active_scan
from reconflow.cli import main
from reconflow.models import OpenPort
from reconflow.nmap_scan import NmapError, build_command, parse_xml, run_nmap
from reconflow.runner import CommandResult
from reconflow.scope import AuthorizationError


def nmap_xml(host, ip, ports, extra_hosts=""):
    """Minimal Nmap-style XML. ports: list of (protocol, portid, state, service attrs dict)."""
    port_xml = ""
    for proto, portid, state, svc in ports:
        attrs = " ".join(f'{k}="{v}"' for k, v in svc.items())
        service = f"<service {attrs}/>" if svc else ""
        port_xml += f'<port protocol="{proto}" portid="{portid}"><state state="{state}"/>{service}</port>'
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sT -sV" version="7.94SVN">
<host><status state="up"/><address addr="{ip}" addrtype="ipv4"/>
<hostnames><hostname name="{host}" type="user"/></hostnames>
<ports>{port_xml}</ports></host>
{extra_hosts}
</nmaprun>"""


WWW_XML = nmap_xml("www.example.com", "192.0.2.10", [
    ("tcp", 443, "open", {"name": "http", "product": "nginx", "version": "1.18.0", "extrainfo": "Ubuntu",
                          "method": "probed", "conf": "10"}),
    ("tcp", 80, "open", {"name": "http", "product": "nginx"}),
    ("tcp", 80, "open", {"name": "http", "product": "duplicate"}),        # duplicate port
    ("tcp", 8080, "open", {"name": "http-proxy"}),                        # not requested
    ("udp", 53, "open", {"name": "domain"}),                              # not TCP / not requested
], extra_hosts='<host><address addr="203.0.113.9" addrtype="ipv4"/><hostnames>'
               '<hostname name="evil.other-site.net" type="user"/></hostnames><ports>'
               '<port protocol="tcp" portid="3389"><state state="open"/></port></ports></host>')

API_XML = nmap_xml("api.example.com", "198.51.100.20", [
    ("tcp", 22, "open", {"name": "ssh", "product": "OpenSSH", "version": "8.9p1"}),
    ("tcp", 8443, "filtered", {}),
])

SUBFINDER_OUTPUT = "www.example.com\napi.example.com\ndev.example.com\ncdn.other-site.net\n"
DNSX_OUTPUT = "\n".join([
    json.dumps({"host": "www.example.com", "a": ["192.0.2.10"]}),
    json.dumps({"host": "api.example.com", "a": ["198.51.100.20"]}),
])
HTTPX_OUTPUT = json.dumps({"url": "https://www.example.com", "status_code": 200, "title": "Welcome",
                           "webserver": "nginx", "tech": ["Nginx"]})
NAABU_OUTPUT = "\n".join(json.dumps(r) for r in [
    {"host": "www.example.com", "ip": "192.0.2.10", "port": 443, "protocol": "tcp"},
    {"host": "www.example.com", "ip": "192.0.2.10", "port": 80, "protocol": "tcp"},
    {"host": "api.example.com", "ip": "198.51.100.20", "port": 22, "protocol": "tcp"},
    {"host": "api.example.com", "ip": "198.51.100.20", "port": 8443, "protocol": "tcp"},
])


def ok(stdout):
    return CommandResult(args=[], returncode=0, stdout=stdout)


def nmap_by_host(args):
    """Return the XML matching the host Nmap was asked to scan (last argument)."""
    return ok({"www.example.com": WWW_XML, "api.example.com": API_XML}[args[-1]])


ALL_TOOLS = {"subfinder": ok(SUBFINDER_OUTPUT), "dnsx": ok(DNSX_OUTPUT), "httpx": ok(HTTPX_OUTPUT),
             "naabu": ok(NAABU_OUTPUT), "nmap": nmap_by_host, "katana": ok(""), "nuclei": ok("")}


@pytest.fixture
def fake_tools(monkeypatch):
    """Mock tools. Values may be a CommandResult or a function(args) -> CommandResult."""
    calls = []

    def install(results: dict, installed=("subfinder", "dnsx", "httpx", "naabu", "nmap", "katana",
                                         "nuclei")):
        monkeypatch.setattr(runner, "is_installed", lambda tool: tool in installed)

        def fake_run(args, timeout, input_text=None):
            calls.append({"args": args, "timeout": timeout, "input": input_text})
            value = results[args[0]]
            return value(args) if callable(value) else value

        monkeypatch.setattr(runner, "run_command", fake_run)
        return calls

    return install


def port(host, number, ip=""):
    return OpenPort(host=host, port=number, protocol="tcp", service="", source="naabu", ip=ip)


# --- XML parsing and service/version extraction ---------------------------------------

def test_parse_xml_extracts_service_and_version():
    services = {s.port: s for s in parse_xml(WWW_XML, "www.example.com", {80, 443}).services}
    https = services[443]
    assert (https.state, https.service, https.product) == ("open", "http", "nginx")
    assert https.version == "1.18.0 (Ubuntu)" and https.ip == "192.0.2.10"
    assert services[80].product == "nginx" and services[80].version == ""


def test_parse_xml_handles_missing_service_element():
    services = {s.port: s for s in parse_xml(API_XML, "api.example.com", {22, 8443}).services}
    assert services[8443].state == "filtered" and services[8443].service == ""
    assert services[22].product == "OpenSSH" and services[22].version == "8.9p1"


def test_parse_xml_keeps_only_requested_host_and_ports():
    result = parse_xml(WWW_XML, "www.example.com", {80, 443})
    assert [s.port for s in result.services] == [80, 443]
    # duplicate 80, unrequested 8080, udp 53, and the other host's 3389
    assert result.dropped == 4


@pytest.mark.parametrize("bad", ["", "not xml at all", "<html><body>hi</body></html>", "<nmaprun><host>"])
def test_parse_xml_rejects_invalid_output(bad):
    with pytest.raises(NmapError):
        parse_xml(bad, "www.example.com", {80})


# --- Command safety -----------------------------------------------------------------

def test_build_command_is_light_and_scoped():
    cmd = build_command("www.example.com", [443, 80, 80], timeout=120)
    assert cmd[0] == "nmap" and cmd[-1] == "www.example.com"
    assert "-sT" in cmd and "-sV" in cmd and "--version-light" in cmd
    assert cmd[cmd.index("-p") + 1] == "80,443"
    assert cmd[cmd.index("-oX") + 1] == "-"
    assert cmd[cmd.index("--host-timeout") + 1] == "120s"
    for forbidden in ("-sU", "-sS", "-sC", "-A", "-O", "--script", "--version-all", "-p-"):
        assert forbidden not in cmd
    assert not any(arg.startswith("--script") for arg in cmd)


@pytest.mark.parametrize("host", ["-oN/tmp/x", "evil host", "localhost", ""])
def test_build_command_rejects_unsafe_hosts(host):
    with pytest.raises(NmapError):
        build_command(host, [80], timeout=60)


def test_build_command_rejects_invalid_ports():
    with pytest.raises(NmapError):
        build_command("www.example.com", [0, 70000], timeout=60)


# --- Adapter behaviour ----------------------------------------------------------------

def test_run_nmap_scans_each_host_with_only_its_ports(fake_tools):
    calls = fake_tools({"nmap": nmap_by_host})
    result = run_nmap([port("www.example.com", 443), port("www.example.com", 80),
                       port("api.example.com", 22), port("api.example.com", 8443)], timeout=60)
    by_host = {c["args"][-1]: c["args"][c["args"].index("-p") + 1] for c in calls}
    assert by_host == {"api.example.com": "22,8443", "www.example.com": "80,443"}
    assert len(result.services) == 4


def test_run_nmap_no_ports_does_not_run(fake_tools):
    calls = fake_tools({})
    assert run_nmap([]).services == [] and calls == []


def test_missing_nmap(fake_tools):
    calls = fake_tools({}, installed=("naabu",))
    with pytest.raises(NmapError, match="Nmap is not installed"):
        run_nmap([port("www.example.com", 443)])
    assert calls == []


def test_nmap_timeout(fake_tools):
    fake_tools({"nmap": CommandResult(args=[], timed_out=True, error="timed out")})
    with pytest.raises(NmapError, match="timed out .* on www.example.com"):
        run_nmap([port("www.example.com", 443)], timeout=10)


def test_nmap_nonzero_exit(fake_tools):
    fake_tools({"nmap": CommandResult(args=[], returncode=1, stderr="Failed to resolve")})
    with pytest.raises(NmapError, match="exit code 1: Failed to resolve"):
        run_nmap([port("www.example.com", 443)])


def test_nmap_start_error(fake_tools):
    fake_tools({"nmap": CommandResult(args=[], error="Could not run 'nmap': permission denied")})
    with pytest.raises(NmapError, match="permission denied"):
        run_nmap([port("www.example.com", 443)])


def test_nmap_invalid_xml_is_an_error(fake_tools):
    fake_tools({"nmap": ok("Starting Nmap... not xml")})
    with pytest.raises(NmapError, match="could not be parsed"):
        run_nmap([port("www.example.com", 443)])


# --- Scope protection ---------------------------------------------------------------

def test_active_scan_nmap_only_gets_naabu_ports_of_in_scope_hosts(fake_tools):
    calls = fake_tools(ALL_TOOLS)
    run_active_scan("example.com", authorized=True)
    nmap_calls = [c["args"] for c in calls if c["args"][0] == "nmap"]
    targets = {args[-1]: args[args.index("-p") + 1] for args in nmap_calls}
    assert targets == {"api.example.com": "22,8443", "www.example.com": "80,443"}
    assert not any("other-site.net" in " ".join(args) for args in nmap_calls)


def test_active_scan_drops_unrequested_nmap_results(fake_tools):
    fake_tools(ALL_TOOLS)
    result = run_active_scan("example.com", authorized=True)
    assert all(p.host.endswith(".example.com") for p in result.open_ports)
    assert not any(p.port in (8080, 53, 3389) for p in result.open_ports)
    assert any("Dropped 4 Nmap results" in w for w in result.warnings)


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

    assert [c["args"][0] for c in calls] == ["subfinder", "dnsx", "httpx", "naabu", "nmap", "nmap", "katana",
                                                "nuclei"]
    ports = {(p.host, p.port): p for p in result.open_ports}
    www = ports[("www.example.com", 443)]
    assert (www.state, www.service, www.product, www.version) == ("open", "http", "nginx", "1.18.0 (Ubuntu)")
    assert www.source == "naabu+nmap" and www.ip == "192.0.2.10"
    assert ports[("api.example.com", 22)].product == "OpenSSH"
    assert ports[("api.example.com", 8443)].state == "filtered"
    assert any("1 ports found by Naabu as not open" in w for w in result.warnings)
    assert any("Nuclei safe templates matched nothing" in w for w in result.warnings)
    assert result.findings == []


def test_active_workflow_skips_nmap_when_no_open_ports(fake_tools):
    tools = dict(ALL_TOOLS, naabu=ok(""))
    calls = fake_tools(tools)
    result = run_active_scan("example.com", authorized=True)
    assert "nmap" not in [c["args"][0] for c in calls]
    assert any("Nmap was skipped" in w for w in result.warnings)


def test_cli_missing_nmap_stops_without_report(fake_tools, tmp_path, capsys):
    fake_tools(ALL_TOOLS, installed=("subfinder", "dnsx", "httpx", "naabu"))
    code = main(["scan", "--target", "example.com", "--mode", "active", "--use-tools",
                 "--authorized", "--out", str(tmp_path)])
    assert code == 4 and "Nmap is not installed" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []


# --- Report output ------------------------------------------------------------------

def test_reports_contain_service_and_version(fake_tools, tmp_path):
    fake_tools(ALL_TOOLS)
    code = main(["scan", "--target", "example.com", "--mode", "active", "--use-tools",
                 "--authorized", "--out", str(tmp_path)])
    assert code == 0

    data = json.loads(next(tmp_path.glob("*.json")).read_text())
    ports = {(p["host"], p["port"]): p for p in data["open_ports"]}
    assert ports[("www.example.com", 443)]["product"] == "nginx"
    assert ports[("www.example.com", 443)]["version"] == "1.18.0 (Ubuntu)"
    assert ports[("api.example.com", 8443)]["state"] == "filtered"
    assert "version" not in ports[("api.example.com", 8443)]       # empty optional field omitted

    rows = {r["value"]: r for r in csv.DictReader(next(tmp_path.glob("*.csv")).open()) if r["type"] == "open_port"}
    assert rows["www.example.com:443/tcp"]["details"] == \
        "http; product=nginx; version=1.18.0 (Ubuntu); state=open; ip=192.0.2.10"
    assert rows["www.example.com:443/tcp"]["source"] == "naabu+nmap"

    html = next(tmp_path.glob("*.html")).read_text()
    for header in ("<th>State</th>", "<th>Product</th>", "<th>Version</th>", "<th>IP</th>"):
        assert header in html
    assert "1.18.0 (Ubuntu)" in html and "OpenSSH" in html and "SAMPLE DATA" not in html


def test_demo_reports_keep_original_port_shape():
    from reconflow.demo_data import build_scan_result
    from reconflow.reporting import render_html

    result = build_scan_result("example.com", "active", authorized=True)
    for p in result.to_dict()["open_ports"]:
        assert not {"state", "product", "version", "ip"} & set(p)
    html = render_html(result)
    assert "<th>State</th>" not in html and "<th>Version</th>" not in html
