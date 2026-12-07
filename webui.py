"""Optional local web dashboard for SubCracker."""

import argparse
import io
import re
import threading
import uuid
from pathlib import Path


def _scanner_args(domain, wordlist, output_dir, threads, timeout, report):
    return argparse.Namespace(
        url=domain, output_dir=output_dir, threads=threads, timeout=timeout,
        wordlist=[wordlist], dns_servers=None, user_agent=None,
        ignore_ssl_errors=False, report=report, ports="", check_takeover=False,
        crawl=False, crawl_depth=2, crawl_timeout=5.0, max_crawl_urls=500,
        verbose=0,
    )


def create_app(output_dir="output"):
    try:
        from flask import Flask, abort, jsonify, render_template_string, request, send_file
    except ImportError as exc:
        raise RuntimeError("Web UI requires Flask. Install it with: pip install Flask") from exc

    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024
    root = Path(output_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    uploads = root / "web_uploads"
    uploads.mkdir(exist_ok=True)
    state = {"busy": False, "error": None, "domain": None, "results": [], "progress": "Ready"}
    lock = threading.RLock()

    page = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SubCracker // Recon Console</title><style>
:root{color-scheme:dark;--bg:#080d16;--panel:#101a29;--line:#21354a;--cyan:#43e5f5;--green:#6ef0b0;--muted:#8ba2b9;--text:#e4f1ff;--amber:#f2c66d}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 80% -20%,#123244 0,transparent 45%),var(--bg);color:var(--text);font:15px/1.5 ui-sans-serif,system-ui,Segoe UI,sans-serif}main{max-width:1200px;margin:auto;padding:36px 22px}header{display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--line);padding-bottom:22px;margin-bottom:24px}.brand{font:800 22px ui-monospace,monospace;letter-spacing:.12em}.brand span{color:var(--cyan)}.pill,.btn{border:1px solid var(--line);border-radius:8px;padding:9px 13px;color:var(--text);background:#0b1420}.pill{font:12px ui-monospace,monospace;color:var(--green)}h1{font-size:28px;margin:0 0 5px}p{color:var(--muted);margin-top:0}.grid{display:grid;grid-template-columns:360px 1fr;gap:18px}.panel{background:linear-gradient(145deg,#111c2b,#0c1420);border:1px solid var(--line);border-radius:14px;padding:20px;box-shadow:0 15px 50px #0003}h2{font-size:15px;text-transform:uppercase;letter-spacing:.12em;color:var(--cyan);margin:0 0 18px}label{display:block;color:var(--muted);font-size:12px;margin:14px 0 6px}input,textarea{width:100%;background:#070d15;border:1px solid var(--line);border-radius:8px;color:var(--text);padding:10px;font:inherit}textarea{min-height:105px;resize:vertical}.row{display:grid;grid-template-columns:1fr 1fr;gap:12px}.btn{cursor:pointer;background:#102b38;border-color:#205665;color:var(--cyan);font-weight:700}.btn:hover{background:#164050}.btn:disabled{opacity:.5;cursor:wait}.toolbar{display:flex;gap:9px;flex-wrap:wrap;align-items:center;margin:4px 0 16px}.stats{display:flex;gap:10px;margin:14px 0}.stat{background:#08121c;border:1px solid var(--line);border-radius:9px;padding:11px 14px;min-width:100px}.stat b{font-size:20px;color:var(--green);display:block}.stat small{color:var(--muted)}.tablewrap{overflow:auto;max-height:58vh}table{width:100%;border-collapse:collapse;font:13px ui-monospace,monospace}th,td{text-align:left;padding:11px 9px;border-bottom:1px solid #1c2b3a;white-space:nowrap}th{position:sticky;top:0;background:#101a29;color:var(--muted)}td:first-child{color:var(--cyan)}.status{color:var(--green)}.status.no{color:var(--amber)}.small{padding:6px 9px;font-size:12px}.notice{color:var(--amber);font-size:12px;margin-top:15px}.empty{text-align:center;padding:80px 15px;color:var(--muted)}#state{color:var(--muted);font:12px ui-monospace,monospace}@media(max-width:850px){.grid{grid-template-columns:1fr}header{align-items:flex-start;gap:12px;flex-direction:column}}
</style></head><body><main><header><div class="brand">SUB<span>CRACKER</span> <small style="font-size:11px;color:#8ba2b9">/ RECON CONSOLE</small></div><span class="pill">● LOCAL SESSION</span></header>
<h1>Subdomain operations</h1><p>Load a wordlist, resolve candidate hosts, review HTTP status, then export or capture a page.</p>
<div class="grid"><section class="panel"><h2>New enumeration</h2><form id="scan"><label>Authorized root domain</label><input name="domain" placeholder="example.com" required pattern="[A-Za-z0-9.-]+"><label>Subdomain list file</label><input name="wordlist" type="file" accept=".txt,.list,.csv"><label>Or paste labels / hostnames</label><textarea name="lines" placeholder="www&#10;api&#10;staging.example.com"></textarea><div class="row"><div><label>Threads (1–100)</label><input name="threads" type="number" min="1" max="100" value="30"></div><div><label>Timeout (seconds)</label><input name="timeout" type="number" min="1" max="20" value="3"></div></div><label><input name="report" type="checkbox" checked style="width:auto"> Generate HTML report</label><button class="btn" id="start" style="width:100%;margin-top:18px">▶ Start enumeration</button></form><div class="notice">Use only on domains you are authorized to assess. Large lists may take time.</div></section>
<section class="panel"><div style="display:flex;justify-content:space-between;gap:10px;align-items:center"><h2 style="margin:0">Live results</h2><span id="state">Ready</span></div><div class="stats"><div class="stat"><b id="count">0</b><small>resolved hosts</small></div><div class="stat"><b id="http">0</b><small>HTTP responses</small></div><div class="stat"><b id="codes">—</b><small>unique codes</small></div></div><div class="toolbar"><input id="filter" placeholder="Filter host or status…" style="max-width:260px"><button class="btn small" onclick="download('txt')">Export hosts</button><button class="btn small" onclick="download('status')">Export host + status</button><button class="btn small" onclick="download('csv')">Export CSV</button></div><div class="tablewrap"><table><thead><tr><th>SUBDOMAIN</th><th>IP</th><th>HTTP</th><th>SERVER</th><th>CAPTURE</th></tr></thead><tbody id="rows"></tbody></table><div class="empty" id="empty">Load a wordlist or paste candidate labels to begin.</div></div></section></div></main>
<script>
const form=document.querySelector('#scan'),start=document.querySelector('#start'),filter=document.querySelector('#filter');
form.onsubmit=async e=>{e.preventDefault();start.disabled=true;document.querySelector('#state').textContent='Enumeration running…';let d=new FormData(form);try{let r=await fetch('/scan',{method:'POST',body:d}),j=await r.json();if(!r.ok)throw Error(j.error||'Unable to start');document.querySelector('#state').textContent=j.progress;await refresh()}catch(x){document.querySelector('#state').textContent=x.message}finally{start.disabled=false}};
async function refresh(){let r=await fetch('/api/results'),d=await r.json();document.querySelector('#state').textContent=d.progress+(d.busy?' · RUNNING':'');let rs=d.results||[];document.querySelector('#count').textContent=rs.length;document.querySelector('#http').textContent=rs.filter(x=>x.status_code).length;document.querySelector('#codes').textContent=[...new Set(rs.map(x=>x.status_code).filter(Boolean))].sort().join(', ')||'—';document.querySelector('#empty').style.display=rs.length?'none':'block';let q=filter.value.toLowerCase();document.querySelector('#rows').innerHTML=rs.filter(x=>(x.subdomain+' '+x.status_code).toLowerCase().includes(q)).map(x=>`<tr><td>${esc(x.subdomain)}</td><td>${esc(x.ip||'—')}</td><td class="status ${x.status_code?'':'no'}">${x.status_code||'NO HTTP'}</td><td>${esc(x.server||'—')}</td><td><button class="btn small" onclick="capture('${encodeURIComponent(x.subdomain)}')">PNG</button></td></tr>`).join('')}
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}filter.oninput=refresh;
function download(kind){location.href='/export?format='+kind}async function capture(host){document.querySelector('#state').textContent='Capturing '+decodeURIComponent(host)+'…';let r=await fetch('/screenshot?host='+host);if(!r.ok){let j=await r.json();alert(j.error||'Capture failed');document.querySelector('#state').textContent='Ready';return}let b=await r.blob(),a=document.createElement('a');a.href=URL.createObjectURL(b);a.download=decodeURIComponent(host)+'.png';a.click();URL.revokeObjectURL(a.href);document.querySelector('#state').textContent='Screenshot captured'}
setInterval(refresh,3000);refresh();
</script></body></html>'''

    @app.get("/")
    def index():
        return render_template_string(page)

    def run_scan(domain, wordlist, threads, timeout, report):
        try:
            from subcracker import SubCracker
            scanner = SubCracker(_scanner_args(domain, str(wordlist), str(root), threads, timeout, report))
            with lock:
                state.update({"progress": "Resolving candidates", "domain": domain})
            if scanner.scan_subdomains():
                scanner.output_results()
                with lock:
                    state.update({"results": scanner.valid_subdomains, "progress": "Complete", "error": None})
            else:
                with lock:
                    state.update({"results": [], "progress": "No results", "error": "The target did not resolve or the wordlist was empty."})
        except Exception as exc:
            with lock:
                state.update({"progress": "Scan failed", "error": str(exc)})
        finally:
            if wordlist.exists():
                wordlist.unlink()
            with lock:
                state["busy"] = False

    @app.post("/scan")
    def start_scan():
        domain = (request.form.get("domain") or "").strip().lower().rstrip(".")
        if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", domain):
            return jsonify(error="Enter a valid root domain."), 400
        try:
            threads = min(100, max(1, int(request.form.get("threads", 30))))
            timeout = min(20.0, max(1.0, float(request.form.get("timeout", 3))))
        except ValueError:
            return jsonify(error="Threads and timeout must be valid numbers."), 400
        with lock:
            if state["busy"]:
                return jsonify(error="A scan is already running."), 409
        upload = request.files.get("wordlist")
        lines = request.form.get("lines", "")
        if not lines.strip() and (not upload or not upload.filename):
            return jsonify(error="Upload a list or paste candidate labels."), 400
        path = uploads / (uuid.uuid4().hex + ".txt")
        source = []
        if upload and upload.filename:
            source.extend(upload.stream.read().decode("utf-8", errors="ignore").splitlines())
        source.extend(lines.splitlines())
        # Accept labels, full hostnames within the chosen zone, and pasted URLs.
        candidates = set()
        for raw in source:
            raw = raw.strip().lower()
            if not raw or raw.startswith("#"):
                continue
            raw = re.sub(r"^https?://", "", raw).split("/", 1)[0].split(":", 1)[0].rstrip(".")
            if raw == domain:
                continue
            if raw.endswith("." + domain):
                raw = raw[:-(len(domain) + 1)]
            if re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*", raw):
                candidates.add(raw)
        if not candidates:
            return jsonify(error="No valid labels for that domain were found in the supplied list."), 400
        path.write_text("\n".join(sorted(candidates)) + "\n", encoding="utf-8")
        with lock:
            if state["busy"]:
                if path.exists():
                    path.unlink()
                return jsonify(error="A scan is already running."), 409
            state.update({"busy": True, "error": None, "domain": domain, "results": [], "progress": "Queued"})
        report = request.form.get("report") == "on"
        threading.Thread(target=run_scan, args=(domain, path, threads, timeout, report), daemon=True).start()
        return jsonify(progress="Queued")

    @app.get("/api/results")
    def api_results():
        with lock:
            return jsonify({"busy": state["busy"], "error": state["error"], "progress": state["progress"], "results": state["results"]})

    @app.get("/export")
    def export():
        fmt = request.args.get("format", "txt")
        with lock:
            rows = sorted(state["results"], key=lambda item: item["subdomain"])
        if not rows:
            abort(404, "No results to export")
        if fmt == "txt":
            body = "\n".join(row["subdomain"] for row in rows) + "\n"
            name, mime = "subdomains.txt", "text/plain"
        elif fmt == "status":
            body = "\n".join(f"{row['subdomain']}\t{row.get('status_code') or 'no-http'}" for row in rows) + "\n"
            name, mime = "subdomains_status.txt", "text/plain"
        elif fmt == "csv":
            import csv
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(["subdomain", "ip", "status_code", "server"])
            writer.writerows([[r["subdomain"], r.get("ip"), r.get("status_code"), r.get("server")] for r in rows])
            body, name, mime = output.getvalue(), "subdomains.csv", "text/csv"
        else:
            return jsonify(error="Unknown export format."), 400
        return send_file(io.BytesIO(body.encode("utf-8")), mimetype=mime, as_attachment=True, download_name=name)

    @app.get("/screenshot")
    def screenshot():
        host = request.args.get("host", "").lower().rstrip(".")
        with lock:
            domain = state["domain"]
            allowed = {row["subdomain"] for row in state["results"]}
        if not domain or host not in allowed or not host.endswith("." + domain):
            return jsonify(error="Choose a host from the current scan results."), 400
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            return jsonify(error="Screenshot support requires Playwright: pip install playwright && playwright install chromium"), 501
        target = root / "screenshots"
        target.mkdir(exist_ok=True)
        image_path = target / (re.sub(r"[^a-zA-Z0-9.-]", "_", host) + ".png")
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                page = browser.new_page(viewport={"width": 1440, "height": 1000}, device_scale_factor=1)
                try:
                    page.goto("https://" + host, wait_until="domcontentloaded", timeout=15000)
                except Exception:
                    page.goto("http://" + host, wait_until="domcontentloaded", timeout=15000)
                page.screenshot(path=str(image_path), full_page=True, timeout=15000)
                browser.close()
            return send_file(image_path, mimetype="image/png", as_attachment=True, download_name=image_path.name)
        except Exception as exc:
            return jsonify(error="Screenshot failed: " + str(exc)), 502

    return app


def run_web(host="127.0.0.1", port=8765, output_dir="output"):
    app = create_app(output_dir)
    print(f"SubCracker web console: http://{host}:{port}")
    app.run(host=host, port=port, threaded=True, debug=False)
