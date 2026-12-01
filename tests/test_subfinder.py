"""Subfinder integration tests. Subfinder is always mocked; no real scans are performed."""

import json
import sys

import pytest

from reconflow import runner
from reconflow.cli import main
from reconflow.passive_scan import run_passive_scan
from reconflow.runner import CommandResult, run_command
from reconflow.subfinder import SubfinderError, build_command, parse_output, run_subfinder

SAMPLE_OUTPUT = """www.example.com
api.example.com
WWW.Example.com
api.example.com.
*.dev.example.com

[INF] Enumerating subdomains for example.com
mail.example.com
cdn.other-site.net
not a host
"""


@pytest.fixture
def fake_subfinder(monkeypatch):
    """Pretend Subfinder is installed and return a chosen CommandResult."""
    calls = []

    def install(result: CommandResult):
        monkeypatch.setattr(runner, "is_installed", lambda tool: True)

        def fake_run(args, timeout):
            calls.append((args, timeout))
            return result

        monkeypatch.setattr(runner, "run_command", fake_run)
        return calls

    return install


# --- Parsing and de-duplication ---------------------------------------------------

def test_parse_output_extracts_hosts():
    hosts = parse_output(SAMPLE_OUTPUT)
    assert "www.example.com" in hosts and "mail.example.com" in hosts
    assert "dev.example.com" in hosts            # wildcard prefix removed
    assert not any(h.startswith("[") or " " in h for h in hosts)


def test_parse_output_removes_duplicates():
    hosts = parse_output(SAMPLE_OUTPUT)
    assert hosts.count("www.example.com") == 1
    assert hosts.count("api.example.com") == 1
    assert hosts == sorted(set(hosts))


def test_parse_output_empty():
    assert parse_output("") == []


def test_build_command_is_passive_list():
    assert build_command("example.com") == ["subfinder", "-d", "example.com", "-silent"]


# --- Adapter behaviour ----------------------------------------------------------------

def test_run_subfinder_success(fake_subfinder):
    calls = fake_subfinder(CommandResult(args=[], returncode=0, stdout=SAMPLE_OUTPUT))
    hosts = run_subfinder("Example.com", timeout=30)
    assert "api.example.com" in hosts
    assert calls == [(["subfinder", "-d", "example.com", "-silent"], 30)]


def test_missing_subfinder(monkeypatch):
    monkeypatch.setattr(runner, "is_installed", lambda tool: False)
    monkeypatch.setattr(runner, "run_command", lambda *a, **k: pytest.fail("must not run"))
    with pytest.raises(SubfinderError, match="not installed"):
        run_subfinder("example.com")


def test_subfinder_timeout(fake_subfinder):
    fake_subfinder(CommandResult(args=[], timed_out=True, error="timed out"))
    with pytest.raises(SubfinderError, match="timed out"):
        run_subfinder("example.com", timeout=5)


def test_subfinder_nonzero_exit(fake_subfinder):
    fake_subfinder(CommandResult(args=[], returncode=1, stderr="config error"))
    with pytest.raises(SubfinderError, match="exit code 1: config error"):
        run_subfinder("example.com")


def test_subfinder_start_error(fake_subfinder):
    fake_subfinder(CommandResult(args=[], error="Could not run 'subfinder': permission denied"))
    with pytest.raises(SubfinderError, match="permission denied"):
        run_subfinder("example.com")


# --- Passive scan + CLI -------------------------------------------------------------

def test_passive_scan_filters_scope(fake_subfinder):
    fake_subfinder(CommandResult(args=[], returncode=0, stdout=SAMPLE_OUTPUT))
    result = run_passive_scan("example.com")
    names = [s.name for s in result.subdomains]
    assert result.data_source == "tools" and result.mode == "passive"
    assert "cdn.other-site.net" not in names and result.out_of_scope == ["cdn.other-site.net"]
    assert all(s.source == "subfinder" for s in result.subdomains)
    assert result.live_hosts == [] and result.open_ports == [] and result.findings == []


def test_passive_scan_no_results_warns(fake_subfinder):
    fake_subfinder(CommandResult(args=[], returncode=0, stdout=""))
    result = run_passive_scan("example.com")
    assert result.subdomains == []
    assert any("no in-scope subdomains" in w for w in result.warnings)


def test_cli_use_tools_writes_report(fake_subfinder, tmp_path):
    fake_subfinder(CommandResult(args=[], returncode=0, stdout=SAMPLE_OUTPUT))
    code = main(["scan", "--target", "example.com", "--mode", "passive", "--use-tools", "--out", str(tmp_path)])
    assert code == 0
    data = json.loads(next(tmp_path.glob("*.json")).read_text())
    assert data["data_source"] == "tools" and data["summary"]["subdomains"] == 4
    assert "SAMPLE DATA" not in next(tmp_path.glob("*.html")).read_text()


def test_cli_missing_subfinder_reports_error(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(runner, "is_installed", lambda tool: False)
    code = main(["scan", "--target", "example.com", "--use-tools", "--out", str(tmp_path)])
    assert code == 4
    assert "Subfinder is not installed" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []


def test_cli_use_tools_active_needs_authorization(monkeypatch, tmp_path):
    monkeypatch.setattr(runner, "run_command", lambda *a, **k: pytest.fail("must not run"))
    code = main(["scan", "--target", "example.com", "--mode", "active",
                 "--use-tools", "--out", str(tmp_path)])
    assert code == 3


def test_cli_without_flag_never_runs_subfinder(monkeypatch, tmp_path):
    monkeypatch.setattr(runner, "run_command", lambda *a, **k: pytest.fail("must not run"))
    assert main(["scan", "--target", "example.com", "--out", str(tmp_path)]) == 0


# --- Runner (uses the local Python interpreter only) ----------------------------------

def test_runner_success():
    result = run_command([sys.executable, "-c", "print('hello')"], timeout=10)
    assert result.ok and result.stdout.strip() == "hello"


def test_runner_timeout():
    result = run_command([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.5)
    assert result.timed_out and not result.ok


def test_runner_missing_executable():
    result = run_command(["reconflow-no-such-tool-xyz"], timeout=5)
    assert not result.ok and "not installed" in result.error


def test_runner_nonzero_exit():
    result = run_command([sys.executable, "-c", "import sys; sys.exit(3)"], timeout=10)
    assert result.returncode == 3 and not result.ok
