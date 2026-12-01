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

**MVP status:** by default, results come from built-in sample data and every such report is labelled
`SAMPLE DATA`. ReconFlow orchestrates existing open-source tools (Subfinder, HTTPX, Nmap, Nuclei and
others, which it did not create). Real integrations so far, used only when you add `--use-tools`:

- **Passive:** Subfinder (subdomain discovery from third-party sources)
- **Discovery:** Subfinder → DNSX → HTTPX. Requires `--authorized`.
  1. Subfinder finds subdomains; out-of-scope hosts are rejected.
  2. DNSX resolves them to IP addresses (25 threads, 100 queries/second, 2 retries).
  3. HTTPX probes only the resolved, in-scope hosts and records URL, status code, title, web server,
     technologies, content length and redirect location (25 threads, 50 requests/second, 10 s per
     request, 1 retry; redirects are recorded, not followed).
- **Active:** Subfinder → DNSX → HTTPX → Naabu → Nmap → Katana → Nuclei. Requires `--use-tools --authorized`.
  4. Naabu checks the top 100 TCP ports of the resolved, in-scope hosts only, and records host, IP,
     port, protocol and (if Naabu reports it) service. Conservative settings: TCP connect scan (no raw
     packets, no root), at most 100 packets/second, 10 workers, 1 retry, 2 s timeout per port, and
     CDN/WAF hosts are limited to ports 80 and 443.
  5. Nmap identifies services only on the exact host:port pairs Naabu found open, one host at a
     time, and records state, service, product and version. It uses a TCP connect scan (`-sT`) with
     light version detection (`-sV --version-light`), `-Pn -n`, 1 retry, at most 50 packets/second,
     a per-host timeout, and XML output. No UDP scan, OS detection, `-sC` or `--script` options are
     used. (Nmap's `-sV` can itself run its built-in "version" category scripts, which only identify
     services; no exploitation or brute-force scripts are run.)
  6. Katana crawls only the live, in-scope URLs found by HTTPX and records each discovered endpoint
     (URL, method, status code, page it was found on). Limits: depth 2, exact-host scope (`-fs fqdn`),
     5 fetchers, 5 URLs at a time, at most 20 requests/second, 10 s per request, 1 retry, 60 s crawl
     time per URL. Form filling, headless browsing and JavaScript crawling are not enabled, so Katana
     only follows links with GET requests and never submits forms. ReconFlow also drops any endpoint
     whose host is not one of the crawled URLs, and keeps at most 1000 endpoints per report.
  7. Nuclei runs a fixed set of safe, non-destructive templates against the same live, in-scope URLs
     found by HTTPX, and records template ID, name, severity, matched URL, host, description and
     remediation (when the template provides them). Findings are de-duplicated (same template, matcher
     and matched URL), sorted most severe first, and limited to 1000 per report; ReconFlow drops any
     finding whose host was not scanned. Limits: at most 20 requests/second, 10 templates in parallel,
     5 hosts per template, 10 s per request, 1 retry, a host is skipped after 10 errors, redirects are
     not followed (`-dr`), no extra probing beyond the given URLs (`-nh`), and no out-of-band callbacks
     to third-party servers (`-ni`). See [Nuclei safe templates](#nuclei-safe-templates).

ReconFlow does not install these tools; they must already be on your PATH
([Subfinder](https://github.com/projectdiscovery/subfinder#installation),
[DNSX](https://github.com/projectdiscovery/dnsx#installation),
[HTTPX](https://github.com/projectdiscovery/httpx#installation),
[Naabu](https://github.com/projectdiscovery/naabu#installation),
[Nmap](https://nmap.org/download),
[Katana](https://github.com/projectdiscovery/katana#installation),
[Nuclei](https://github.com/projectdiscovery/nuclei#install-nuclei) with the community
[nuclei-templates](https://github.com/projectdiscovery/nuclei-templates)). Note: the Python `httpx` client also
installs a command named `httpx`; ReconFlow needs ProjectDiscovery's HTTPX.

## Scan modes

| Mode | Contacts target? | `--authorized` | Collects |
|---|---|---|---|
| **Passive** (default) | No. Third-party sources only (CT logs, passive DNS, web archives) | Not required | Subdomains |
| **Discovery** | Yes: DNS resolution and HTTP probing | Required | + resolved IPs, live hosts, status, titles, servers, technologies |
| **Active** | Yes: plus port and service scanning, safe checks | Required | + open ports, services, findings |

Active mode is limited to non-destructive checks: no exploitation, brute force, credential attacks
or denial of service.

### Nuclei safe templates

The allowlist lives in `reconflow/nuclei.py` (`SAFE_TEMPLATE_CATEGORIES`, `EXCLUDED_TAGS`,
`EXCLUDED_TEMPLATE_IDS`). Paths are relative to your local nuclei-templates folder.

| Category | Templates loaded |
|---|---|
| Misconfiguration | `http/misconfiguration/` |
| Security headers | `http/misconfiguration/http-missing-security-headers.yaml`, `weak-csp-detect.yaml`, `weak-hsts-detect.yaml`, `csp-script-src-wildcard.yaml` |
| SSL/TLS | `ssl/` |
| Public exposure | `http/exposures/` |
| Technology detection | `http/technologies/` |

Inside these folders, only HTTP and SSL templates run (`-pt http,ssl`), and these are never run:

- **Excluded by tag (`-etags`):** DoS, fuzzing and brute force (`dos`, `fuzz`, `fuzzing`, `bruteforce`,
  `brute-force`); credential attacks (`default-login`, `creds-stuffing`); intrusive templates (`intrusive`,
  plus the misspelling `instrusive` used by some templates); exploitation and injection checks (`rce`,
  `sqli`, `xss`, `lfi`, `rfi`, `ssrf`, `ssti`, `xxe`, `injection`, `deserialization`, `traversal`,
  `file-upload`, `log4j`, `redirect`, `auth-bypass`, `bypass`, `exploit`, `cve`, `kev`, `edb`,
  `packetstorm`); out-of-band callbacks (`oast`, `oob`); using the target as a proxy, enumerating users,
  takeover checks (`proxy`, `enum`, `takeover`); and Nuclei's own default exclusions (`local`, `txt-service`).
- **Excluded by template ID (`-eid`):** templates in the allowed folders that change state or send many
  requests without being tagged as such: `nacos-create-user` (creates a user),
  `unauthenticated-varnish-cache-purge` (purges the cache), `dragonfly-public-signup` (registers an
  account), `graphql-alias-batching`, `graphql-array-batching`, `graphql-directive-overloading`
  (rate-limit and resource-exhaustion tests), `zip-backup-files` (about 1,300 file-name guesses) and
  `gitlab-api-user-enum` (user enumeration).
- **Never enabled:** DAST/fuzzing mode (`-dast`), headless browser, code, JavaScript, network, DNS and
  file templates, automatic scan (`-as`), cloud upload, template updates, and automatic remediation.
  Nuclei only reports; it does not fix anything.

With Nuclei v3.11.1 and the nuclei-templates copy used during development (checked offline with
`nuclei -tl`, without any target), this selection loads about 2,780 templates; the number changes
when your templates are updated. Most send GET
requests; a small number of detection templates send read-only POST requests (for example GraphQL
introspection or JSON-RPC version queries) or OPTIONS requests.

## Project structure

```
reconflow/
  __init__.py      project name, version, ethical warning
  models.py        data classes (Subdomain, LiveHost, OpenPort, Finding, ScanResult) and mode definitions
  scope.py         target validation, scope checks, authorization check
  demo_data.py     sample results and the mode-aware scan builder
  runner.py        safe subprocess runner (list arguments, no shell, timeout)
  subfinder.py     Subfinder adapter: availability check, run, parse, de-duplicate
  passive_scan.py  real passive scan (used with --use-tools)
  dnsx.py          DNSX adapter: availability check, resolve hosts, parse, de-duplicate
  httpx_probe.py   HTTPX adapter: availability check, probe hosts, parse JSON, de-duplicate
  discovery_scan.py  real discovery scan: Subfinder → DNSX → HTTPX (used with --use-tools --authorized)
  naabu.py         Naabu adapter: availability check, top-port scan, parse JSON, de-duplicate
  nmap_scan.py     Nmap adapter: service/version detection on Naabu's ports, parse XML
  katana.py        Katana adapter: shallow crawl of live URLs, parse JSONL, de-duplicate endpoints
  nuclei.py        Nuclei adapter: safe-template allowlist, scan live URLs, parse JSONL, de-duplicate findings
  active_scan.py   real active scan: discovery workflow → Naabu → Nmap → Katana → Nuclei (used with --use-tools --authorized)
  reporting.py     JSON / CSV / HTML report writers
  cli.py           command-line interface
  dashboard.py     Streamlit dashboard
tests/
  test_core.py     core tests (sample data only, no real network traffic)
  test_subfinder.py  Subfinder/runner tests (Subfinder is mocked)
  test_dnsx.py     DNSX tests (tools are mocked)
  test_httpx.py    HTTPX and Subfinder → DNSX → HTTPX workflow tests (tools are mocked)
  test_naabu.py    Naabu and active workflow tests (tools are mocked)
  test_nmap.py     Nmap and active workflow tests (tools are mocked)
  test_katana.py   Katana and complete active workflow tests (tools are mocked)
  test_nuclei.py   Nuclei, safe-template, report and dashboard tests (tools are mocked)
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

# Real passive scan with Subfinder (third-party sources only, nothing is sent to the target)
python -m reconflow.cli scan --target yourdomain.com --mode passive --use-tools
python -m reconflow.cli scan --target yourdomain.com --mode passive --use-tools --timeout 120

# Real discovery scan: Subfinder → DNSX → HTTPX
# (sends DNS queries and HTTP requests to discovered hosts, so --authorized is required)
python -m reconflow.cli scan --target yourdomain.com --mode discovery --use-tools --authorized

# Real active scan: Subfinder → DNSX → HTTPX → Naabu → Nmap → Katana → Nuclei
# (connects to ports, crawls web pages and runs safe Nuclei checks; see the warning below)
python -m reconflow.cli scan --target yourdomain.com --mode active --use-tools --authorized

# Tests
python -m pytest

# Dashboard (run the demo first, or use the "Generate demo reports" button)
streamlit run reconflow/dashboard.py
```

Exit codes: `0` success, `1` could not write reports, `2` invalid target or option, `3` authorization
missing, `4` external tool missing, failed or timed out (no report is written).

> ⚠️ **Active-scan safety warning:** a real active scan opens TCP connections to many ports on every
> resolved host, Nmap then sends service-identification probes to each open port, and Katana requests
> many pages on every live website (it follows links, so it may also trigger GET-based actions such as
> "logout" or tracking links). Nuclei then sends a few thousand check requests to every live website.
> Its safe templates are read-only, but they request sensitive paths (such as `/.git/config` or
> backup files), which security monitoring will flag. Port scanning, service probing, crawling and
> vulnerability checks without permission may be illegal and can trigger intrusion-detection alerts, rate limiting, log noise on the target, or abuse
> reports. Run it only against systems you own or are explicitly authorized in writing
> to test, ideally within an agreed time window, and inform the system owner beforehand.

## Limitations

- Real tool integration covers passive (Subfinder), discovery (Subfinder → DNSX → HTTPX) and active
  (+ Naabu top-100 TCP ports → Nmap service/version detection → Katana crawling → Nuclei safe checks).
- Only the top 100 TCP ports are checked and UDP is never scanned, so services on other ports are missed.
- Light version detection (`--version-light`) can leave the service, product or version empty or
  imprecise. Treat versions as hints to verify, not confirmed facts.
- Nmap runs once per host in sequence, so scans of many hosts take longer; `--timeout` applies to
  each host.
- HTTPX probes default HTTP/HTTPS ports only; services on other ports are not detected yet.
- Katana's shallow crawl (depth 2, no JavaScript or headless rendering, links only) will miss
  endpoints that are deep, generated by JavaScript, or only reachable through forms or logins.
- Discovered endpoints are shown in the JSON, CSV and HTML reports; the dashboard does not list them yet.
- The Katana run shares the `--timeout` limit (default 300 s). Crawling many live URLs can exceed it,
  so raise `--timeout` for large scopes.
- Nuclei runs only the safe categories above. CVE, exploitation, default-login, fuzzing and
  takeover templates are excluded, so known vulnerabilities in the detected software are not checked.
- Nuclei scans only the live URLs HTTPX found (default HTTP/HTTPS ports). It does not scan the extra
  ports Naabu found, the endpoints Katana discovered, or anything behind a login.
- Template results depend on the nuclei-templates version installed on your machine; templates can
  give false positives or false negatives. Verify each finding manually before reporting it.
- Because redirects are not followed, checks run only on the exact URLs HTTPX recorded.
- The tag and ID exclusions rely on template metadata. A template that changes state but is not
  tagged as such could still run; review `nuclei -tl` with the same filters after updating templates.
- The Nuclei run shares the `--timeout` limit (default 300 s). Scanning several live URLs at 20
  requests/second can exceed it, so raise `--timeout` (for example `--timeout 1800`) for larger scopes.
- If the nuclei-templates folder is missing, Nuclei may try to download it on first run, or it fails
  and ReconFlow stops with exit code 4. ReconFlow does not install or update templates.
- A clean report does not mean a target is secure. This is not a full penetration test.
