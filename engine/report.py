"""Output writers: TXT, host+status TXT, JSON, CSV, findings JSON and HTML."""

from __future__ import annotations

import csv
import json
import os
from datetime import datetime
from typing import Dict, List

from .console import COLORS, console, logger
from .models import Finding, Host, ScanConfig, Severity

_SEV_HTML = {
    "CRITICAL": "#c0392b",
    "HIGH": "#e74c3c",
    "MEDIUM": "#f39c12",
    "LOW": "#2980b9",
    "INFO": "#7f8c8d",
}


def _esc(text) -> str:
    if not isinstance(text, str):
        text = str(text)
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )


class Reporter:
    def __init__(self, config: ScanConfig, root: str) -> None:
        self.config = config
        self.root = root
        self.output_dir = config.output_dir

    def write(
        self,
        hosts: List[Host],
        findings: List[Finding],
        meta: Dict,
    ) -> List[str]:
        if not self.output_dir:
            return []
        os.makedirs(self.output_dir, exist_ok=True)
        live = [h for h in hosts if h.ips]
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        base = os.path.join(self.output_dir, f"{self.root}_{timestamp}")
        written: List[str] = []

        try:
            path = base + "_subdomains.txt"
            with open(path, "w", encoding="utf-8") as fh:
                for h in sorted(live, key=lambda x: x.host):
                    fh.write(h.host + "\n")
            written.append(path)

            path = base + "_subdomains_status.txt"
            with open(path, "w", encoding="utf-8") as fh:
                for h in sorted(live, key=lambda x: x.host):
                    fh.write(f"{h.host}\t{h.status_code or 'no-http'}\n")
            written.append(path)

            path = base + "_hosts.json"
            with open(path, "w", encoding="utf-8") as fh:
                json.dump([h.to_dict() for h in live], fh, indent=2)
            written.append(path)

            path = base + "_results.csv"
            with open(path, "w", newline="", encoding="utf-8") as fh:
                writer = csv.writer(fh)
                writer.writerow(
                    ["subdomain", "ip", "status_code", "server", "cname",
                     "technologies", "open_ports", "max_severity", "findings"]
                )
                for h in sorted(live, key=lambda x: x.host):
                    writer.writerow([
                        h.host, h.ip, h.status_code, h.server, h.cname,
                        "|".join(h.technologies), ",".join(map(str, h.open_ports)),
                        str(h.max_severity()), len(h.findings),
                    ])
            written.append(path)

            if findings:
                path = base + "_findings.json"
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump([f.to_dict() for f in findings], fh, indent=2)
                written.append(path)

            if self.config.report:
                path = base + "_report.html"
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(self._html(live, findings, meta))
                written.append(path)

            console.print(f"[bold {COLORS['success']}]Results saved:[/]")
            for p in written:
                console.print(f"  [{COLORS['info']}]{p}[/]")
        except Exception as exc:  # noqa: BLE001
            console.print(f"[{COLORS['error']}]Error saving results: {exc}[/]")
            logger.error("report error: %s", exc)
        return written

    # ------------------------------------------------------------------ html
    def _html(self, hosts: List[Host], findings: List[Finding], meta: Dict) -> str:
        sev_counts: Dict[str, int] = {}
        for f in findings:
            sev_counts[str(f.severity)] = sev_counts.get(str(f.severity), 0) + 1
        sev_badges = "".join(
            f'<span class="badge" style="background:{_SEV_HTML[s]}">{s}: {sev_counts.get(s,0)}</span>'
            for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        )

        finding_rows = "".join(
            f"""<tr>
                <td><span class="sev" style="background:{_SEV_HTML.get(str(f.severity), '#777')}">{_esc(str(f.severity))}</span></td>
                <td>{_esc(f.host)}</td>
                <td>{_esc(f.title)}</td>
                <td>{'✔ confirmed' if f.confirmed else 'needs-verify'}</td>
                <td class="mono">{_esc(f.evidence)}</td>
            </tr>"""
            for f in findings
        ) or '<tr><td colspan="5" class="muted">No findings reported.</td></tr>'

        host_rows = "".join(
            f"""<tr>
                <td class="mono">{_esc(h.host)}</td>
                <td>{_esc(h.ip or '—')}</td>
                <td>{_esc(h.status_code or 'no-http')}</td>
                <td>{_esc(h.server or '—')}</td>
                <td>{_esc(', '.join(h.technologies) or '—')}</td>
                <td>{_esc(', '.join(map(str, h.open_ports)) or '—')}</td>
                <td><span class="sev" style="background:{_SEV_HTML.get(str(h.max_severity()), '#777')}">{_esc(str(h.max_severity()))}</span></td>
            </tr>"""
            for h in sorted(hosts, key=lambda x: (-int(x.max_severity()), x.host))
        )

        return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SubCracker Report — {_esc(self.root)}</title><style>
:root{{--bg:#0d1420;--panel:#141e2e;--line:#243449;--text:#e6eefb;--muted:#8aa0ba;--accent:#43e5f5}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,Segoe UI,sans-serif}}
header{{padding:28px 32px;border-bottom:1px solid var(--line);background:linear-gradient(120deg,#102031,#0d1420)}}
h1{{margin:0;font-size:24px}}h2{{color:var(--accent);font-size:14px;letter-spacing:.1em;text-transform:uppercase;margin:28px 0 12px}}
.wrap{{max-width:1200px;margin:auto;padding:24px 32px}}.muted{{color:var(--muted)}}.mono{{font-family:ui-monospace,monospace;font-size:12px}}
.cards{{display:flex;gap:14px;flex-wrap:wrap;margin:18px 0}}.card{{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 18px;min-width:130px}}
.card b{{display:block;font-size:26px;color:var(--accent)}}
.badge,.sev{{display:inline-block;color:#fff;border-radius:6px;padding:3px 9px;font-size:12px;margin:2px}}
table{{width:100%;border-collapse:collapse;margin-top:8px;font-size:13px}}th,td{{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top}}
th{{color:var(--muted);position:sticky;top:0;background:var(--panel)}}tr:hover{{background:#172539}}
footer{{padding:24px 32px;color:var(--muted);border-top:1px solid var(--line);font-size:12px}}
</style></head><body>
<header><div class="wrap" style="padding:0">
<h1>SubCracker — {_esc(self.root)}</h1>
<p class="muted">Mode: {_esc(self.config.mode)} · {_esc(meta.get('started',''))} · duration {_esc(meta.get('duration',''))}</p>
</div></header>
<div class="wrap">
<div class="cards">
<div class="card"><b>{len(hosts)}</b>live hosts</div>
<div class="card"><b>{meta.get('candidates',0)}</b>candidates tried</div>
<div class="card"><b>{len(findings)}</b>findings</div>
<div class="card"><b>{sum(1 for f in findings if f.confirmed)}</b>confirmed</div>
</div>
<div>{sev_badges}</div>
<h2>Findings</h2>
<table><thead><tr><th>Severity</th><th>Host</th><th>Finding</th><th>State</th><th>Evidence</th></tr></thead>
<tbody>{finding_rows}</tbody></table>
<h2>Live hosts</h2>
<table><thead><tr><th>Host</th><th>IP</th><th>HTTP</th><th>Server</th><th>Tech</th><th>Ports</th><th>Max sev</th></tr></thead>
<tbody>{host_rows}</tbody></table>
</div>
<footer>Generated by SubCracker v3.0 · Authorized testing only · https://github.com/0xsh4n/subcracker</footer>
</body></html>"""
