"""Optional local web dashboard for SubCracker v3.

Drives the same :class:`engine.pipeline.Pipeline` as the CLI and exposes the
full control surface: phase selection, sources, threads/timeout, ports,
crawling, the smart engine (mutation rounds), active probing (rate limit), DNS
servers and TLS handling.  It can also build a **target-specific wordlist**
(OSINT + Wayback + optional scrape) and offer it for download, and a running
scan can be stopped cooperatively.

Keep it bound to localhost unless you have separately secured access.
"""

import io
import re
import threading
import uuid
from pathlib import Path


def _build_config(output_dir, **kw):
    from engine.models import ScanConfig

    return ScanConfig(
        target=kw["domain"],
        output_dir=output_dir,
        mode=kw.get("mode", "recon"),
        threads=kw.get("threads", 30),
        timeout=kw.get("timeout", 3.0),
        dns_servers=kw.get("dns_servers", []),
        verify_ssl=kw.get("verify_ssl", True),
        wordlist_files=[str(kw["wordlist"])] if kw.get("wordlist") else [],
        passive=kw.get("passive", False),
        crawl=kw.get("crawl", False),
        crawl_depth=kw.get("crawl_depth", 2),
        smart=kw.get("smart", False),
        mutation_rounds=kw.get("mutation_rounds", 2),
        ports=kw.get("ports", "80,443,8080,8443"),
        active=kw.get("active", False),
        rate_limit=kw.get("rate_limit", 0.0),
        report=kw.get("report", False),
    )


def create_app(output_dir="output"):
    try:
        from flask import (
            Flask,
            abort,
            jsonify,
            render_template_string,
            request,
            send_file,
        )
    except ImportError as exc:
        raise RuntimeError("Web UI requires Flask. Install it with: pip install Flask") from exc

    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024
    root = Path(output_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    uploads = root / "web_uploads"
    uploads.mkdir(exist_ok=True)
    state = {
        "busy": False, "error": None, "domain": None, "results": [],
        "findings": [], "progress": "Ready", "cancel": None,
        "wl_busy": False, "wl_progress": "Idle", "wl_count": 0,
        "wl_file": None, "wl_error": None,
    }
    lock = threading.RLock()

    page = PAGE

    @app.get("/")
    def index():
        return render_template_string(page)

    # ------------------------------------------------------------- scanning
    def run_scan(config, wordlist, cancel):
        from engine.pipeline import Pipeline

        try:
            with lock:
                state.update({"progress": "Running " + config.mode})
            pipeline = Pipeline(config, cancel=cancel.is_set)
            with lock:
                state["domain"] = pipeline.root
            ok = pipeline.run()
            live = [h.to_dict() for h in pipeline.hosts if h.ips]
            with lock:
                stopped = cancel.is_set()
                state.update({
                    "results": live,
                    "findings": [f.to_dict() for f in pipeline.findings],
                    "progress": "Stopped" if stopped else ("Complete" if ok else "No results"),
                    "error": None if ok else "Target did not resolve or no candidates.",
                })
        except Exception as exc:  # noqa: BLE001
            with lock:
                state.update({"progress": "Run failed", "error": str(exc)})
        finally:
            try:
                if wordlist and wordlist.exists():
                    wordlist.unlink()
            except Exception:  # noqa: BLE001
                pass
            with lock:
                state["busy"] = False

    @app.post("/scan")
    def start_scan():
        domain = (request.form.get("domain") or "").strip().lower().rstrip(".")
        if not re.fullmatch(
            r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", domain
        ):
            return jsonify(error="Enter a valid root domain."), 400
        try:
            threads = min(200, max(1, int(request.form.get("threads", 30))))
            timeout = min(30.0, max(1.0, float(request.form.get("timeout", 3))))
            crawl_depth = min(5, max(1, int(request.form.get("crawl_depth", 2))))
            mutation_rounds = min(5, max(0, int(request.form.get("mutation_rounds", 2))))
            rate_limit = min(5.0, max(0.0, float(request.form.get("rate_limit", 0))))
        except ValueError:
            return jsonify(error="Numeric fields must be valid numbers."), 400

        mode = request.form.get("mode", "recon")
        if mode not in ("recon", "detect", "exploit", "full"):
            mode = "recon"
        passive = request.form.get("passive") == "on"
        smart = request.form.get("smart") == "on"
        active = request.form.get("active") == "on"
        crawl = request.form.get("crawl") == "on"
        report = request.form.get("report") == "on"
        verify_ssl = request.form.get("ignore_ssl") != "on"
        ports = re.sub(r"[^0-9,]", "", request.form.get("ports", "80,443,8080,8443")) or "80,443"
        dns_raw = request.form.get("dns_servers", "").strip()
        dns_servers = [d for d in re.split(r"[\s,]+", dns_raw) if d] if dns_raw else []

        with lock:
            if state["busy"]:
                return jsonify(error="A run is already in progress."), 409

        upload = request.files.get("wordlist")
        lines = request.form.get("lines", "")
        source = []
        if upload and upload.filename:
            source.extend(upload.stream.read().decode("utf-8", errors="ignore").splitlines())
        source.extend(lines.splitlines())
        candidates = set()
        for raw in source:
            raw = raw.strip().lower()
            if not raw or raw.startswith("#"):
                continue
            raw = re.sub(r"^https?://", "", raw).split("/", 1)[0].split(":", 1)[0].rstrip(".")
            if raw == domain:
                continue
            if raw.endswith("." + domain):
                raw = raw[: -(len(domain) + 1)]
            if re.fullmatch(
                r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*",
                raw,
            ):
                candidates.add(raw)

        if not candidates and not passive and not smart:
            return jsonify(
                error="Provide a list/labels, or enable passive OSINT or smart mode."
            ), 400

        wordlist_path = None
        if candidates:
            wordlist_path = uploads / (uuid.uuid4().hex + ".txt")
            wordlist_path.write_text("\n".join(sorted(candidates)) + "\n", encoding="utf-8")

        cancel = threading.Event()
        with lock:
            if state["busy"]:
                if wordlist_path and wordlist_path.exists():
                    wordlist_path.unlink()
                return jsonify(error="A run is already in progress."), 409
            state.update({
                "busy": True, "error": None, "domain": domain, "results": [],
                "findings": [], "progress": "Queued", "cancel": cancel,
            })

        config = _build_config(
            str(root), domain=domain, mode=mode, threads=threads, timeout=timeout,
            dns_servers=dns_servers, verify_ssl=verify_ssl, wordlist=wordlist_path,
            passive=passive, crawl=crawl, crawl_depth=crawl_depth, smart=smart,
            mutation_rounds=mutation_rounds, ports=ports, active=active,
            rate_limit=rate_limit, report=report,
        )
        threading.Thread(
            target=run_scan, args=(config, wordlist_path, cancel), daemon=True
        ).start()
        return jsonify(progress="Queued")

    @app.post("/stop")
    def stop_scan():
        with lock:
            cancel = state.get("cancel")
            if not state["busy"] or cancel is None:
                return jsonify(error="Nothing is running."), 400
            cancel.set()
            state["progress"] = "Stopping..."
        return jsonify(progress="Stopping")

    # --------------------------------------------------------- wordlist gen
    def run_wordlist(domain, use_wayback, use_scrape):
        from engine.harvest import TargetHarvester

        try:
            path = root / ("wordlist_" + re.sub(r"[^a-z0-9.-]", "_", domain) + ".txt")
            harvester = TargetHarvester(
                domain,
                user_agent="SubCracker/3.0 (+https://github.com/0xsh4n/subcracker)",
                verify_ssl=True,
                timeout=10.0,
            )

            def progress(msg):
                with lock:
                    state["wl_progress"] = msg

            stats = harvester.generate_to_file(
                str(path), cap=50000, use_passive=True,
                use_wayback=use_wayback, use_scrape=use_scrape, progress=progress,
            )
            with lock:
                state.update({
                    "wl_file": str(path), "wl_count": stats["written"],
                    "wl_progress": (
                        f"Done — {stats['written']} candidates "
                        f"({stats['real_labels']} real labels)"
                    ),
                    "wl_error": None,
                })
        except Exception as exc:  # noqa: BLE001
            with lock:
                state.update({"wl_progress": "Failed", "wl_error": str(exc)})
        finally:
            with lock:
                state["wl_busy"] = False

    @app.post("/wordlist")
    def start_wordlist():
        domain = (request.form.get("domain") or "").strip().lower().rstrip(".")
        if not re.fullmatch(
            r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", domain
        ):
            return jsonify(error="Enter a valid root domain."), 400
        use_wayback = request.form.get("wayback", "on") == "on"
        use_scrape = request.form.get("scrape") == "on"
        with lock:
            if state["wl_busy"]:
                return jsonify(error="A wordlist build is already running."), 409
            state.update({
                "wl_busy": True, "wl_progress": "Starting...", "wl_count": 0,
                "wl_file": None, "wl_error": None,
            })
        threading.Thread(
            target=run_wordlist, args=(domain, use_wayback, use_scrape), daemon=True
        ).start()
        return jsonify(progress="Queued")

    @app.get("/wordlist/download")
    def download_wordlist():
        with lock:
            path = state.get("wl_file")
        if not path or not Path(path).exists():
            return jsonify(error="No wordlist available yet."), 404
        return send_file(path, mimetype="text/plain", as_attachment=True,
                         download_name=Path(path).name)

    # ------------------------------------------------------------- status
    @app.get("/api/results")
    def api_results():
        with lock:
            return jsonify({
                "busy": state["busy"], "error": state["error"],
                "progress": state["progress"], "results": state["results"],
                "findings": state["findings"],
                "wl_busy": state["wl_busy"], "wl_progress": state["wl_progress"],
                "wl_count": state["wl_count"], "wl_ready": bool(state["wl_file"]),
                "wl_error": state["wl_error"],
            })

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
            body = "\n".join(
                f"{row['subdomain']}\t{row.get('status_code') or 'no-http'}" for row in rows
            ) + "\n"
            name, mime = "subdomains_status.txt", "text/plain"
        elif fmt == "csv":
            import csv

            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(["subdomain", "ip", "status_code", "server", "technologies"])
            writer.writerows(
                [[r["subdomain"], r.get("ip"), r.get("status_code"), r.get("server"),
                  "|".join(r.get("technologies", []))] for r in rows]
            )
            body, name, mime = output.getvalue(), "subdomains.csv", "text/csv"
        else:
            return jsonify(error="Unknown export format."), 400
        return send_file(io.BytesIO(body.encode("utf-8")), mimetype=mime,
                         as_attachment=True, download_name=name)

    @app.get("/screenshot")
    def screenshot():
        host = request.args.get("host", "").lower().rstrip(".")
        with lock:
            domain = state["domain"]
            allowed = {row["subdomain"] for row in state["results"]}
        if not domain or host not in allowed or not host.endswith("." + domain):
            return jsonify(error="Choose a host from the current results."), 400
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            return jsonify(
                error="Screenshot support requires Playwright: pip install playwright && playwright install chromium"
            ), 501
        target = root / "screenshots"
        target.mkdir(exist_ok=True)
        image_path = target / (re.sub(r"[^a-zA-Z0-9.-]", "_", host) + ".png")
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                page_obj = browser.new_page(
                    viewport={"width": 1440, "height": 1000}, device_scale_factor=1
                )
                try:
                    page_obj.goto("https://" + host, wait_until="domcontentloaded", timeout=15000)
                except Exception:
                    page_obj.goto("http://" + host, wait_until="domcontentloaded", timeout=15000)
                page_obj.screenshot(path=str(image_path), full_page=True, timeout=15000)
                browser.close()
            return send_file(image_path, mimetype="image/png",
                             as_attachment=True, download_name=image_path.name)
        except Exception as exc:  # noqa: BLE001
            return jsonify(error="Screenshot failed: " + str(exc)), 502

    return app


def run_web(host="127.0.0.1", port=8765, output_dir="output"):
    app = create_app(output_dir)
    print(f"SubCracker web console: http://{host}:{port}")
    app.run(host=host, port=port, threaded=True, debug=False)


PAGE = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SubCracker // Pipeline Console</title><style>
:root{color-scheme:dark;--bg:#080d16;--panel:#101a29;--line:#21354a;--cyan:#43e5f5;--green:#6ef0b0;--muted:#8ba2b9;--text:#e4f1ff;--amber:#f2c66d;--red:#ff6b6b}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 80% -20%,#123244 0,transparent 45%),var(--bg);color:var(--text);font:15px/1.5 ui-sans-serif,system-ui,Segoe UI,sans-serif}main{max-width:1280px;margin:auto;padding:30px 20px}header{display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--line);padding-bottom:20px;margin-bottom:22px}.brand{font:800 22px ui-monospace,monospace;letter-spacing:.12em}.brand span{color:var(--cyan)}.pill,.btn{border:1px solid var(--line);border-radius:8px;padding:9px 13px;color:var(--text);background:#0b1420}.pill{font:12px ui-monospace,monospace;color:var(--green)}h1{font-size:26px;margin:0 0 4px}p{color:var(--muted);margin-top:0}.grid{display:grid;grid-template-columns:380px 1fr;gap:18px}.panel{background:linear-gradient(145deg,#111c2b,#0c1420);border:1px solid var(--line);border-radius:14px;padding:18px;box-shadow:0 15px 50px #0003;margin-bottom:18px}h2{font-size:14px;text-transform:uppercase;letter-spacing:.12em;color:var(--cyan);margin:0 0 14px}label{display:block;color:var(--muted);font-size:12px;margin:12px 0 5px}input,textarea,select{width:100%;background:#070d15;border:1px solid var(--line);border-radius:8px;color:var(--text);padding:9px;font:inherit}textarea{min-height:70px;resize:vertical}.row{display:grid;grid-template-columns:1fr 1fr;gap:10px}.row3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:10px}.chk{display:flex;gap:8px;align-items:center;margin:9px 0;color:var(--text);font-size:13px}.chk input{width:auto}.btn{cursor:pointer;background:#102b38;border-color:#205665;color:var(--cyan);font-weight:700}.btn:hover{background:#164050}.btn:disabled{opacity:.5;cursor:wait}.btn.stop{background:#331218;border-color:#6b2530;color:var(--red)}.adv{border:1px solid var(--line);border-radius:8px;padding:0 12px;margin-top:12px}.adv summary{cursor:pointer;padding:10px 0;color:var(--cyan);font-size:12px;letter-spacing:.08em;text-transform:uppercase}.stats{display:flex;gap:10px;margin:12px 0;flex-wrap:wrap}.stat{background:#08121c;border:1px solid var(--line);border-radius:9px;padding:10px 13px;min-width:86px}.stat b{font-size:19px;color:var(--green);display:block}.stat small{color:var(--muted)}.tablewrap{overflow:auto;max-height:38vh}table{width:100%;border-collapse:collapse;font:13px ui-monospace,monospace}th,td{text-align:left;padding:9px;border-bottom:1px solid #1c2b3a;white-space:nowrap}th{position:sticky;top:0;background:#101a29;color:var(--muted)}td:first-child{color:var(--cyan)}.status{color:var(--green)}.status.no{color:var(--amber)}.small{padding:6px 9px;font-size:12px}.notice{color:var(--amber);font-size:12px;margin-top:12px}.empty{text-align:center;padding:40px 15px;color:var(--muted)}#state,#wlstate{color:var(--muted);font:12px ui-monospace,monospace}.sev{display:inline-block;padding:2px 8px;border-radius:5px;color:#08121c;font-weight:700;font-size:11px}.CRITICAL{background:#ff6b6b}.HIGH{background:#ff9f43}.MEDIUM{background:#f2c66d}.LOW{background:#43e5f5}.INFO{background:#8ba2b9}@media(max-width:900px){.grid{grid-template-columns:1fr}}
</style></head><body><main>
<header><div class="brand">SUB<span>CRACKER</span> <small style="font-size:11px;color:#8ba2b9">/ PIPELINE CONSOLE v3</small></div><span class="pill">● LOCAL SESSION</span></header>
<h1>Recon → detect → exploit</h1><p>Full control over the pipeline, plus a target-specific wordlist builder.</p>
<div class="grid">
<div>
<section class="panel"><h2>New run</h2><form id="scan">
<label>Authorized root domain</label><input name="domain" id="domain" placeholder="example.com" required pattern="[A-Za-z0-9.-]+">
<label>Phase</label><select name="mode"><option value="recon">recon — discover live hosts</option><option value="detect">detect — fingerprint + takeover + signals</option><option value="exploit">exploit — detect then confirm</option><option value="full">full — everything</option></select>
<div class="chk"><input type="checkbox" name="passive" id="passive" checked><label for="passive" style="margin:0">Passive OSINT (crt.sh, OTX, Anubis…)</label></div>
<div class="chk"><input type="checkbox" name="smart" id="smart"><label for="smart" style="margin:0">Smart mutation engine</label></div>
<div class="chk"><input type="checkbox" name="crawl" id="crawl"><label for="crawl" style="margin:0">Crawl site for hints</label></div>
<div class="chk"><input type="checkbox" name="active" id="active"><label for="active" style="margin:0">Active probing (noisier)</label></div>
<label>Subdomain list file (optional)</label><input name="wordlist" type="file" accept=".txt,.list,.csv">
<label>Or paste labels / hostnames</label><textarea name="lines" placeholder="www&#10;api&#10;staging.example.com"></textarea>
<details class="adv"><summary>Advanced options</summary>
<div class="row"><div><label>Threads</label><input name="threads" type="number" min="1" max="200" value="30"></div><div><label>Timeout (s)</label><input name="timeout" type="number" min="1" max="30" value="3"></div></div>
<div class="row"><div><label>Mutation rounds</label><input name="mutation_rounds" type="number" min="0" max="5" value="2"></div><div><label>Crawl depth</label><input name="crawl_depth" type="number" min="1" max="5" value="2"></div></div>
<div class="row"><div><label>Active rate-limit (s)</label><input name="rate_limit" type="number" min="0" max="5" step="0.1" value="0"></div><div><label>Ports</label><input name="ports" value="80,443,8080,8443"></div></div>
<label>Custom DNS servers (optional)</label><input name="dns_servers" placeholder="8.8.8.8 1.1.1.1">
<div class="chk"><input type="checkbox" name="ignore_ssl" id="ignore_ssl"><label for="ignore_ssl" style="margin:0">Ignore TLS cert errors</label></div>
<div class="chk"><input type="checkbox" name="report" id="report" checked><label for="report" style="margin:0">Generate HTML report</label></div>
</details>
<div class="row" style="margin-top:14px"><button class="btn" id="start">▶ Start run</button><button type="button" class="btn stop" id="stop" disabled>■ Stop</button></div>
</form><div class="notice">Authorized targets only. Active probing sends extra requests.</div></section>

<section class="panel"><h2>Target wordlist builder</h2><p style="font-size:13px">Builds a wordlist <b>for the domain above</b> from OSINT, the Wayback Machine, and the live site — then mutates it.</p>
<div class="chk"><input type="checkbox" id="wayback" checked><label for="wayback" style="margin:0">Wayback Machine</label></div>
<div class="chk"><input type="checkbox" id="scrape"><label for="scrape" style="margin:0">Scrape live site vocabulary</label></div>
<div class="row" style="margin-top:10px"><button type="button" class="btn" id="wlgo">⚙ Generate wordlist</button><button type="button" class="btn" id="wldl" disabled>⬇ Download</button></div>
<div id="wlstate" style="margin-top:10px">Idle</div></section>
</div>

<section class="panel"><div style="display:flex;justify-content:space-between;gap:10px;align-items:center"><h2 style="margin:0">Live results</h2><span id="state">Ready</span></div>
<div class="stats"><div class="stat"><b id="count">0</b><small>live hosts</small></div><div class="stat"><b id="http">0</b><small>HTTP</small></div><div class="stat"><b id="fcount">0</b><small>findings</small></div><div class="stat"><b id="conf">0</b><small>confirmed</small></div></div>
<div class="toolbar" style="display:flex;gap:9px;flex-wrap:wrap;margin:4px 0 14px"><input id="filter" placeholder="Filter host or status…" style="max-width:220px"><button class="btn small" onclick="download('txt')">Hosts</button><button class="btn small" onclick="download('status')">Host+status</button><button class="btn small" onclick="download('csv')">CSV</button></div>
<div class="tablewrap"><table><thead><tr><th>SUBDOMAIN</th><th>IP</th><th>HTTP</th><th>SERVER</th><th>TECH</th><th>PNG</th></tr></thead><tbody id="rows"></tbody></table><div class="empty" id="empty">Start a run to populate results.</div></div>
<h2 style="margin-top:22px">Findings</h2><div class="tablewrap" style="max-height:32vh"><table><thead><tr><th>SEV</th><th>HOST</th><th>FINDING</th><th>STATE</th><th>EVIDENCE</th></tr></thead><tbody id="findings"></tbody></table><div class="empty" id="fempty">No findings yet.</div></div>
</section></div></main>
<script>
const $=s=>document.querySelector(s);const form=$('#scan'),start=$('#start'),stop=$('#stop'),filter=$('#filter');
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
form.onsubmit=async e=>{e.preventDefault();start.disabled=true;$('#state').textContent='Run starting…';let d=new FormData(form);try{let r=await fetch('/scan',{method:'POST',body:d}),j=await r.json();if(!r.ok)throw Error(j.error||'Unable to start');$('#state').textContent=j.progress}catch(x){$('#state').textContent=x.message;start.disabled=false}await refresh()};
stop.onclick=async()=>{stop.disabled=true;await fetch('/stop',{method:'POST'});$('#state').textContent='Stopping…'};
$('#wlgo').onclick=async()=>{let dom=$('#domain').value.trim();if(!dom){$('#wlstate').textContent='Enter a domain above first.';return}$('#wlgo').disabled=true;let d=new FormData();d.append('domain',dom);d.append('wayback',$('#wayback').checked?'on':'off');if($('#scrape').checked)d.append('scrape','on');try{let r=await fetch('/wordlist',{method:'POST',body:d}),j=await r.json();if(!r.ok)throw Error(j.error||'Failed');$('#wlstate').textContent='Queued…'}catch(x){$('#wlstate').textContent=x.message;$('#wlgo').disabled=false}await refresh()};
$('#wldl').onclick=()=>location.href='/wordlist/download';
function download(kind){location.href='/export?format='+kind}
async function capture(host){$('#state').textContent='Capturing '+decodeURIComponent(host)+'…';let r=await fetch('/screenshot?host='+host);if(!r.ok){let j=await r.json();alert(j.error||'Capture failed');$('#state').textContent='Ready';return}let b=await r.blob(),a=document.createElement('a');a.href=URL.createObjectURL(b);a.download=decodeURIComponent(host)+'.png';a.click();URL.revokeObjectURL(a.href);$('#state').textContent='Screenshot captured'}
async function refresh(){let r=await fetch('/api/results'),d=await r.json();
$('#state').textContent=d.progress+(d.busy?' · RUNNING':'');start.disabled=d.busy;stop.disabled=!d.busy;
let rs=d.results||[],fs=d.findings||[];$('#count').textContent=rs.length;$('#http').textContent=rs.filter(x=>x.status_code).length;$('#fcount').textContent=fs.length;$('#conf').textContent=fs.filter(x=>x.confirmed).length;$('#empty').style.display=rs.length?'none':'block';$('#fempty').style.display=fs.length?'none':'block';
let q=filter.value.toLowerCase();$('#rows').innerHTML=rs.filter(x=>(x.subdomain+' '+x.status_code).toLowerCase().includes(q)).map(x=>`<tr><td>${esc(x.subdomain)}</td><td>${esc(x.ip||'—')}</td><td class="status ${x.status_code?'':'no'}">${x.status_code||'NO HTTP'}</td><td>${esc(x.server||'—')}</td><td>${esc((x.technologies||[]).join(', ')||'—')}</td><td><button class="btn small" onclick="capture('${encodeURIComponent(x.subdomain)}')">PNG</button></td></tr>`).join('');
$('#findings').innerHTML=fs.map(f=>`<tr><td><span class="sev ${esc(f.severity)}">${esc(f.severity)}</span></td><td>${esc(f.host)}</td><td>${esc(f.title)}</td><td>${f.confirmed?'✔':'?'}</td><td>${esc(f.evidence||'')}</td></tr>`).join('');
$('#wlstate').textContent=d.wl_error?('Error: '+d.wl_error):d.wl_progress;$('#wlgo').disabled=d.wl_busy;$('#wldl').disabled=!d.wl_ready;}
filter.oninput=refresh;setInterval(refresh,2500);refresh();
</script></body></html>'''
