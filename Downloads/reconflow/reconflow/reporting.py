"""Write scan results as JSON, CSV and HTML reports."""

from __future__ import annotations

import csv
import json
from html import escape
from pathlib import Path

from . import ETHICAL_WARNING, PROJECT_NAME
from .models import ScanResult

MODE_COLORS = {"passive": "#2f7d4f", "discovery": "#b7791f", "active": "#b42318"}
SEVERITY_COLORS = {"critical": "#7a0916", "high": "#b42318", "medium": "#c4620b", "low": "#8a7300", "info": "#2563a8"}


def report_basename(result: ScanResult) -> str:
    stamp = result.started_at.replace(":", "").replace("-", "").replace("+0000", "Z")
    return f"{result.target}_{result.mode}_{stamp}"


def write_json(result: ScanResult, path: Path) -> Path:
    path.write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
    return path


def csv_rows(result: ScanResult) -> list[dict]:
    """Flatten every result into rows: type, value, details, source."""
    rows = []
    for s in result.subdomains:
        rows.append({"type": "subdomain", "value": s.name, "details": " ".join(s.ips), "source": s.source})
    for h in result.live_hosts:
        details = f"status={h.status_code}; title={h.title}; server={h.server}; tech={', '.join(h.technologies)}"
        rows.append({"type": "live_host", "value": h.url, "details": details, "source": h.source})
    for p in result.open_ports:
        rows.append({"type": "open_port", "value": f"{p.host}:{p.port}/{p.protocol}", "details": p.service,
                     "source": p.source})
    for f in result.findings:
        rows.append({"type": "finding", "value": f.title, "details": f"[{f.severity}] {f.host} - {f.evidence}",
                     "source": f.source})
    return rows


def write_csv(result: ScanResult, path: Path) -> Path:
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["type", "value", "details", "source"])
        writer.writeheader()
        writer.writerows(csv_rows(result))
    return path


def _table(headers: list[str], rows: list[list]) -> str:
    if not rows:
        return "<p class='muted'>None in this mode.</p>"
    head = "".join(f"<th>{escape(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    return f"<div class='scroll'><table><tr>{head}</tr>{body}</table></div>"


def render_html(result: ScanResult) -> str:
    """Build a self-contained HTML report. All values are HTML-escaped."""
    e = escape
    data = result.to_dict()
    summary = data["summary"]
    color = MODE_COLORS[result.mode]

    stats = "".join(
        f"<div class='stat'><div class='muted'>{label}</div><div class='n'>{summary[key]}</div></div>"
        for label, key in [("Subdomains", "subdomains"), ("Live hosts", "live_hosts"),
                           ("Technologies", "technologies"), ("Open ports", "open_ports"), ("Findings", "findings")]
    )
    subdomains = _table(["Subdomain", "IPs", "Source"],
                        [[e(s.name), e(", ".join(s.ips) or "-"), e(s.source)] for s in result.subdomains])
    hosts = _table(["URL", "Status", "Title", "Server", "Technologies"],
                   [[e(h.url), h.status_code, e(h.title), e(h.server), e(", ".join(h.technologies))]
                    for h in result.live_hosts])
    techs = ", ".join(e(t) for t in data["technologies"]) or "<span class='muted'>None in this mode.</span>"
    ports = _table(["Host", "Port", "Protocol", "Service", "Source"],
                   [[e(p.host), p.port, e(p.protocol), e(p.service), e(p.source)] for p in result.open_ports])
    findings = _table(["Severity", "Title", "Host", "Evidence", "Source"],
                      [[f"<span class='sev' style='background:{SEVERITY_COLORS.get(f.severity, '#666')}'>"
                        f"{e(f.severity)}</span>", e(f.title), e(f.host), e(f.evidence), e(f.source)]
                       for f in result.findings])
    warnings = "".join(f"<li>{e(w)}</li>" for w in result.warnings) or "<li>None</li>"
    sample_note = ("<div class='sample'>SAMPLE DATA – this report was generated from built-in demo data. "
                   "No requests were sent to any real system.</div>") if result.data_source == "sample" else ""

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ReconFlow report – {e(result.target)}</title>
<style>
  body {{ font: 15px/1.5 system-ui, sans-serif; margin: 0; background: #f7f7f5; color: #1d1d1b; }}
  main {{ max-width: 1100px; margin: 0 auto; padding: 24px 16px 48px; }}
  h2 {{ font-size: 18px; margin-top: 28px; border-bottom: 1px solid #ddd; padding-bottom: 4px; }}
  .muted {{ color: #6b6b66; }}
  .banner {{ background: {color}; color: #fff; padding: 12px 16px; border-radius: 8px; margin: 12px 0; }}
  .banner b {{ font-size: 20px; text-transform: uppercase; letter-spacing: .04em; }}
  .sample {{ background: #5b3fd1; color: #fff; padding: 8px 12px; border-radius: 6px; display: inline-block; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(150px, 1fr)); gap: 10px; }}
  .stat {{ background: #fff; border: 1px solid #e3e2dd; border-radius: 8px; padding: 10px; }}
  .stat .n {{ font-size: 24px; font-weight: 600; }}
  .scroll {{ overflow-x: auto; background: #fff; border: 1px solid #e3e2dd; border-radius: 8px; }}
  table {{ border-collapse: collapse; width: 100%; font-size: 14px; }}
  th, td {{ text-align: left; padding: 6px 10px; border-bottom: 1px solid #eee; }}
  .sev {{ color: #fff; padding: 1px 8px; border-radius: 999px; font-size: 12px; text-transform: uppercase; }}
  .warn {{ border-left: 4px solid #b42318; padding: 8px 12px; background: #fff; margin-top: 32px; }}
</style></head>
<body><main>
  {sample_note}
  <h1>{e(PROJECT_NAME)}</h1>
  <div class="banner"><b>{e(result.mode)} mode</b><br>{e(data["mode_description"])}</div>
  <p><b>Target:</b> {e(result.target)} &nbsp;·&nbsp; <b>Authorized:</b> {"Yes" if result.authorized else "No (not required for passive)"}
     &nbsp;·&nbsp; <b>Started:</b> {e(result.started_at)} &nbsp;·&nbsp; <b>Ended:</b> {e(result.ended_at)}</p>
  <h2>Summary</h2><div class="grid">{stats}</div>
  <h2>Discovered subdomains</h2>{subdomains}
  <h2>Live hosts</h2>{hosts}
  <h2>Technologies</h2><p>{techs}</p>
  <h2>Open ports</h2>{ports}
  <h2>Findings</h2>{findings}
  <h2>Warnings</h2><ul>{warnings}</ul>
  <div class="warn"><b>Ethical use:</b> {e(ETHICAL_WARNING)}</div>
</main></body></html>
"""


def write_html(result: ScanResult, path: Path) -> Path:
    path.write_text(render_html(result), encoding="utf-8")
    return path


def write_reports(result: ScanResult, out_dir: str | Path = "reports") -> dict[str, Path]:
    """Write JSON, CSV and HTML reports and return their paths."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    base = report_basename(result)
    return {
        "json": write_json(result, out / f"{base}.json"),
        "csv": write_csv(result, out / f"{base}.csv"),
        "html": write_html(result, out / f"{base}.html"),
    }
