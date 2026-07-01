"""
ReconX - Export & Report Scheduler
"""
from __future__ import annotations
import csv
import json
from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from core.config import EXPORTS_DIR, REPORTS_DIR, TEMPLATES_DIR
from core.engine import ScanSession
from core.logger import get_logger

logger = get_logger("scheduler")

# Always rebuild the template to avoid stale/corrupt versions on disk
_TEMPLATE_CONTENT = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ReconX Report - {{ session.target }}</title>
<style>
:root{--bg:#0d1117;--surface:#161b22;--border:#30363d;--accent:#00d4ff;--green:#3fb950;--red:#f85149;--yellow:#d29922;--text:#c9d1d9;}
*{margin:0;padding:0;box-sizing:border-box;}
body{background:var(--bg);color:var(--text);font-family:'Segoe UI',sans-serif;padding:2rem;}
h1{color:var(--accent);margin-bottom:.5rem;}
.meta{color:#8b949e;margin-bottom:2rem;font-size:.9rem;}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:1rem;margin-bottom:2rem;}
.stat-card{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:1rem;text-align:center;}
.stat-card .value{font-size:2rem;font-weight:bold;color:var(--accent);}
.stat-card .label{color:#8b949e;font-size:.8rem;margin-top:.25rem;}
table{width:100%;border-collapse:collapse;background:var(--surface);border-radius:8px;overflow:hidden;margin-bottom:1rem;}
th{background:#21262d;color:var(--accent);padding:.65rem 1rem;text-align:left;font-size:.82rem;}
td{padding:.5rem 1rem;border-bottom:1px solid var(--border);font-size:.82rem;}
tr:hover td{background:#21262d;}
.badge{display:inline-block;padding:.15rem .45rem;border-radius:4px;font-size:.72rem;font-weight:600;}
.bg{background:rgba(63,185,80,.2);color:var(--green);}
.br{background:rgba(248,81,73,.2);color:var(--red);}
.by{background:rgba(210,153,34,.2);color:var(--yellow);}
.bb{background:rgba(0,212,255,.2);color:var(--accent);}
section{margin-bottom:2rem;}
h2{color:var(--accent);margin-bottom:1rem;font-size:1.05rem;border-bottom:1px solid var(--border);padding-bottom:.5rem;}
</style>
</head>
<body>
<h1>⚡ ReconX Report</h1>
<p class="meta">Target: <strong>{{ session.target }}</strong> &nbsp;|&nbsp; Scan ID: {{ session.scan_id }} &nbsp;|&nbsp; Generated: {{ generated_at }}</p>

<div class="stats">
  <div class="stat-card"><div class="value">{{ stats.get('total_subdomains',0) }}</div><div class="label">Subdomains</div></div>
  <div class="stat-card"><div class="value" style="color:var(--green)">{{ stats.get('live_hosts',0) }}</div><div class="label">Live Hosts</div></div>
  <div class="stat-card"><div class="value" style="color:var(--yellow)">{{ stats.get('open_ports',0) }}</div><div class="label">Open Ports</div></div>
  <div class="stat-card"><div class="value" style="color:var(--red)">{{ stats.get('ssl_issues',0) }}</div><div class="label">SSL Issues</div></div>
  <div class="stat-card"><div class="value" style="color:var(--red)">{{ stats.get('takeover_vulnerable',0) }}</div><div class="label">Takeover Vulns</div></div>
  <div class="stat-card"><div class="value">{{ stats.get('avg_security_score',0) }}</div><div class="label">Avg Security Score</div></div>
</div>

{% if vuln_results %}
<section>
<h2>🚨 Subdomain Takeover Vulnerabilities</h2>
<table>
<tr><th>Subdomain</th><th>Service</th><th>IPs</th></tr>
{% for r in vuln_results %}
<tr>
  <td>{{ r.subdomain }}</td>
  <td><span class="badge br">{{ r.takeover_service or 'Unknown' }}</span></td>
  <td>{{ r.ip_addresses | join(', ') }}</td>
</tr>
{% endfor %}
</table>
</section>
{% endif %}

<section>
<h2>🌐 Live Hosts ({{ live_results | length }})</h2>
<table>
<tr><th>Subdomain</th><th>Status</th><th>Title</th><th>Server</th><th>Technologies</th><th>CDN</th><th>WAF</th><th>SSL Issues</th><th>Score</th><th>Ports</th></tr>
{% for r in live_results %}
<tr>
  <td>{{ r.subdomain }}</td>
  <td>
    {% set code = r.http_status or r.https_status or 0 %}
    <span class="badge {% if code and code < 400 %}bg{% elif code %}by{% else %}br{% endif %}">{{ code or '?' }}</span>
  </td>
  <td>{{ (r.title or '')[:50] }}</td>
  <td>{{ r.server or '-' }}</td>
  <td>{% for t in r.technologies %}<span class="badge bb">{{ t }}</span> {% endfor %}</td>
  <td>{{ r.cdn or '-' }}</td>
  <td>{{ r.waf or '-' }}</td>
  <td>
    {% if r.ssl_issues %}
      <span class="badge br">{{ r.ssl_issues | join('; ') }}</span>
    {% else %}-{% endif %}
  </td>
  <td>
    <span class="badge {% if r.security_score >= 70 %}bg{% elif r.security_score >= 40 %}by{% else %}br{% endif %}">
      {{ r.security_score }}
    </span>
  </td>
  <td>{{ r.open_ports | join(', ') or '-' }}</td>
</tr>
{% endfor %}
</table>
</section>

<section>
<h2>💀 Dead / Unresolved ({{ dead_results | length }})</h2>
<table>
<tr><th>Subdomain</th><th>Sources</th><th>IPs</th></tr>
{% for r in dead_results %}
<tr>
  <td>{{ r.subdomain }}</td>
  <td>{{ r.sources | join(', ') }}</td>
  <td>{{ r.ip_addresses | join(', ') or '-' }}</td>
</tr>
{% endfor %}
</table>
</section>
</body>
</html>
"""


class ExportManager:
    """Handles all export and report generation."""

    def __init__(self, session: ScanSession):
        self.session = session
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_target = session.target.replace(".", "_").replace("/", "_")
        self.base_name = f"reconx_{safe_target}_{self.timestamp}"

    def export_json(self) -> Path:
        path = EXPORTS_DIR / f"{self.base_name}.json"
        data = {
            "scan_id": self.session.scan_id,
            "target": self.session.target,
            "started_at": self.session.started_at,
            "completed_at": self.session.completed_at,
            "status": str(self.session.status),
            "stats": self.session.stats,
            "results": {k: v.to_dict() for k, v in self.session.subdomains.items()},
        }
        path.write_text(json.dumps(data, indent=2, default=str))
        logger.info(f"JSON export: {path}")
        return path

    def export_csv(self) -> Path:
        path = EXPORTS_DIR / f"{self.base_name}.csv"
        fields = [
            "subdomain", "ip_addresses", "is_live", "http_status", "https_status",
            "title", "server", "response_time", "technologies", "cdn", "waf",
            "ssl_issues", "security_score", "open_ports", "takeover_vulnerable",
            "takeover_service", "favicon_hash", "sources",
        ]
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            for result in self.session.subdomains.values():
                row = result.to_dict()
                row["ip_addresses"] = ", ".join(row.get("ip_addresses") or [])
                row["technologies"] = ", ".join(row.get("technologies") or [])
                row["open_ports"] = ", ".join(str(p) for p in (row.get("open_ports") or []))
                row["ssl_issues"] = "; ".join(row.get("ssl_issues") or [])
                row["sources"] = ", ".join(row.get("sources") or [])
                writer.writerow(row)
        logger.info(f"CSV export: {path}")
        return path

    def export_html(self) -> Path:
        path = REPORTS_DIR / f"{self.base_name}.html"
        TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)
        template_path = TEMPLATES_DIR / "report.html"
        # Always write fresh template to avoid stale disk version
        template_path.write_text(_TEMPLATE_CONTENT, encoding="utf-8")

        env = Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)))
        template = env.get_template("report.html")

        live_results = [r for r in self.session.subdomains.values() if r.is_live]
        dead_results = [r for r in self.session.subdomains.values() if not r.is_live]
        vuln_results = [r for r in self.session.subdomains.values() if r.takeover_vulnerable]

        html = template.render(
            session=self.session,
            stats=self.session.stats,
            live_results=live_results,
            dead_results=dead_results,
            vuln_results=vuln_results,
            all_results=list(self.session.subdomains.values()),
            generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        )
        path.write_text(html, encoding="utf-8")
        logger.info(f"HTML report: {path}")
        return path