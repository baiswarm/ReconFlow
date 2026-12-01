"""Streamlit dashboard for ReconFlow reports.

    streamlit run reconflow/dashboard.py
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import streamlit as st

# Streamlit runs this file as a script, so make the project root importable.
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reconflow import ETHICAL_WARNING, PROJECT_NAME  # noqa: E402
from reconflow.cli import run_demo  # noqa: E402

# RECONFLOW_REPORTS_DIR lets tests point the dashboard at another folder.
REPORTS_DIR = Path(os.environ.get("RECONFLOW_REPORTS_DIR") or ROOT / "reports")
FINDING_COLUMNS = ["severity", "title", "host", "template_id", "matched_at", "evidence",
                   "description", "remediation", "source"]
MODE_BADGES = {"passive": "🟢 PASSIVE", "discovery": "🟠 DISCOVERY", "active": "🔴 ACTIVE"}


def load_reports() -> list[Path]:
    """Newest JSON report first."""
    if not REPORTS_DIR.exists():
        return []
    return sorted(REPORTS_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)


def show_table(title: str, rows: list[dict], empty_text: str) -> None:
    st.subheader(title)
    if rows:
        st.dataframe(rows, width="stretch", hide_index=True)
    else:
        st.caption(empty_text)


def nuclei_finding_rows(findings: list[dict]) -> list[dict]:
    """Findings from a real Nuclei scan, with every column present and in a fixed order."""
    return [{col: f.get(col, "") for col in FINDING_COLUMNS} for f in findings]


st.set_page_config(page_title="ReconFlow", page_icon="🛰️", layout="wide")
st.title("ReconFlow")
st.caption(PROJECT_NAME)
st.warning(f"⚠️ Ethical use: {ETHICAL_WARNING}")

reports = load_reports()
if not reports:
    st.info("No reports found in the reports/ folder yet.")
    if st.button("Generate demo reports"):
        run_demo(str(REPORTS_DIR))
        st.rerun()
    st.stop()

choice = st.sidebar.selectbox("Report", reports, format_func=lambda p: p.stem)
try:
    data = json.loads(choice.read_text(encoding="utf-8"))
except (OSError, ValueError) as exc:
    st.error(f"Could not read {choice.name}: {exc}")
    st.stop()

mode = data.get("mode", "unknown")
summary = data.get("summary", {})

if data.get("data_source") == "sample":
    st.info("This report was generated from built-in sample data. No requests were sent to any real system.")

col1, col2, col3 = st.columns(3)
col1.metric("Target", data.get("target", "-"))
col2.metric("Scan mode", MODE_BADGES.get(mode, mode.upper()))
col3.metric("Authorized", "Yes" if data.get("authorized") else "No")
st.caption(data.get("mode_description", ""))

m1, m2, m3, m4, m5 = st.columns(5)
m1.metric("Subdomains", summary.get("subdomains", 0))
m2.metric("Live hosts", summary.get("live_hosts", 0))
m3.metric("Technologies", summary.get("technologies", 0))
m4.metric("Open ports", summary.get("open_ports", 0))
m5.metric("Findings", summary.get("findings", 0))

subdomains = [{"subdomain": s["name"], "ips": ", ".join(s["ips"]), "source": s["source"]}
              for s in data.get("subdomains", [])]
show_table("Discovered subdomains", subdomains, "No subdomains.")

live_hosts = [{**h, "technologies": ", ".join(h["technologies"])} for h in data.get("live_hosts", [])]
show_table("Live hosts", live_hosts, "Not collected in passive mode.")

st.subheader("Technologies")
techs = data.get("technologies", [])
st.write(", ".join(techs) if techs else "Not collected in passive mode.")

show_table("Open ports", data.get("open_ports", []), "Only collected in active mode.")
findings = data.get("findings", [])
if any("template_id" in f for f in findings):        # real Nuclei findings (sample findings have no template ID)
    counts = summary.get("findings_by_severity", {})
    st.subheader("Findings")
    st.caption("Nuclei safe templates · " + " · ".join(f"{sev}: {n}" for sev, n in counts.items() if n))
    st.dataframe(nuclei_finding_rows(findings), width="stretch", hide_index=True)
elif data.get("data_source") == "tools" and mode == "active":
    show_table("Findings", findings, "Nuclei safe templates matched nothing. This does not mean there are no issues.")
else:
    show_table("Findings", findings, "Only collected in active mode.")

if data.get("warnings"):
    with st.expander(f"Warnings ({len(data['warnings'])})"):
        for warning in data["warnings"]:
            st.write(f"- {warning}")

st.subheader("Download reports")
d1, d2 = st.columns(2)
d1.download_button("Download JSON", choice.read_bytes(), file_name=choice.name, mime="application/json")
html_path = choice.with_suffix(".html")
if html_path.exists():
    d2.download_button("Download HTML", html_path.read_bytes(), file_name=html_path.name, mime="text/html")
else:
    d2.caption("HTML report not found for this scan.")
