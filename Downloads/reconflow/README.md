# ReconFlow – Authorized Attack-Surface Reconnaissance Pipeline

An authorized attack-surface reconnaissance and security-assessment automation platform.

> ⚠️ **Ethical use:** Only scan domains you own or have explicit written permission to test.
> Unauthorized scanning may be illegal. Discovery and active modes refuse to run without `--authorized`.

## Problem statement

Before a security assessment, teams need to know what they actually expose: subdomains, live web
hosts, technologies and open ports. Collecting this by hand across several tools is slow, hard to
repeat, and easy to do outside the agreed scope. ReconFlow puts the workflow behind one command with
scope checks, authorization gates and a single unified report.

## Features

- Three scan modes (passive, discovery, active) with authorization required for the last two
- Target validation and scope checks (rejects IPs, `localhost`, wildcards, malformed and unrelated hosts)
- De-duplication of discovered subdomains
- JSON, CSV and HTML reports
- Streamlit dashboard with downloadable reports
- Demo mode using built-in sample data. No network requests are made.

**MVP status:** this version produces results from built-in sample data. Every report is labelled
`SAMPLE DATA`. ReconFlow will orchestrate existing open-source tools (Subfinder, HTTPX, Nmap, Nuclei
and others, which it did not create). Those tools are optional at this stage and are not installed
or run. Missing tools are listed as warnings in each report.

## Scan modes

| Mode | Contacts target? | `--authorized` | Collects |
|---|---|---|---|
| **Passive** (default) | No. Third-party sources only (CT logs, passive DNS, web archives) | Not required | Subdomains |
| **Discovery** | Yes: DNS resolution and HTTP probing | Required | + resolved IPs, live hosts, status, titles, servers, technologies |
| **Active** | Yes: plus port and service scanning, safe checks | Required | + open ports, services, findings |

Active mode is limited to non-destructive checks: no exploitation, brute force, credential attacks
or denial of service.

## Project structure

```
reconflow/
  __init__.py      project name, version, ethical warning
  models.py        data classes (Subdomain, LiveHost, OpenPort, Finding, ScanResult) and mode definitions
  scope.py         target validation, scope checks, authorization check
  demo_data.py     sample results and the mode-aware scan builder
  reporting.py     JSON / CSV / HTML report writers
  cli.py           command-line interface
  dashboard.py     Streamlit dashboard
tests/
  test_core.py     tests (sample data only, no real network traffic)
reports/           generated reports
```

## Installation

```bash
git clone <your-repo-url> reconflow && cd reconflow
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Run commands

```bash
# Demo: writes passive, discovery and active sample reports to reports/
python -m reconflow.cli demo

# Scans (sample data in this MVP)
python -m reconflow.cli scan --target example.com --mode passive
python -m reconflow.cli scan --target example.com --mode discovery --authorized
python -m reconflow.cli scan --target example.com --mode active --authorized

# Tests
python -m pytest

# Dashboard (run the demo first, or use the "Generate demo reports" button)
streamlit run reconflow/dashboard.py
```

Exit codes: `0` success, `1` could not write reports, `2` invalid target, `3` authorization missing.

## Limitations

- Results are sample data. Real tool integration is not built yet.
- A clean report does not mean a target is secure. This is not a full penetration test.
