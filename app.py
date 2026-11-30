#!/usr/bin/env python3
"""
Recon Panel — Web (Render/Railway/Termux)
run: python app.py  ->  http://0.0.0.0:5000
"""
import os, socket, time, threading
import concurrent.futures as cf
import requests
import dns.resolver
from urllib.parse import urljoin, urlparse
from flask import Flask, request, jsonify, render_template_string

TIMEOUT = 4
UA = "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36"

COMMON_PORTS = [21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,
    1723,3306,3389,5432,5900,5985,6379,8000,8008,8080,8081,
    8443,8888,9000,9090,10000,27017]
SUBS = ["www","mail","ftp","webmail","smtp","pop","ns1","ns2","dev","test",
    "api","admin","portal","vpn","remote","staging","beta","m","app",
    "shop","blog","cdn","static","assets","img","media","docs","git",
    "jenkins","ci","db","mysql","redis","monitor","grafana","kibana"]
DIRS = ["admin","login","dashboard","api","v1","v2","config","backup",
    "robots.txt",".git/config",".env","wp-admin","phpmyadmin",
    "server-status","uploads","files","download","user","users",
    "test","dev","staging","private","secret","console","debug"]

app = Flask(__name__)
JOBS = {}

def scan_port(host, port):
    try:
        with socket.create_connection((host, port), timeout=1.5):
            return port
    except Exception:
        return None

def grab_banner(host, port):
    try:
        with socket.create_connection((host, port), timeout=3) as s:
            s.sendall(b"\r\n")
            return s.recv(256).decode(errors="ignore").strip()
    except Exception:
        return ""

def portscan(host, ports, log):
    open_ports = []
    with cf.ThreadPoolExecutor(max_workers=100) as ex:
        futs = {ex.submit(scan_port, host, p): p for p in ports}
        for f in cf.as_completed(futs):
            r = f.result()
            if r:
                open_ports.append(r)
                log(f"[+] {r}/tcp open  {grab_banner(host, r)[:60]}")
    return sorted(open_ports)

def subenum(domain, log):
    found = []
    for sub in SUBS:
        fqdn = f"{sub}.{domain}"
        try:
            answers = dns.resolver.resolve(fqdn, "A")
            ips = [a.to_text() for a in answers]
            found.append({"sub": fqdn, "ips": ips})
            log(f"[+] {fqdn} -> {', '.join(ips)}")
        except Exception:
            pass
    return found

def dirb(base, path_list, log):
    found = []
    def check(path):
        url = urljoin(base.rstrip("/") + "/", path)
        try:
            r = requests.get(url, headers={"User-Agent": UA},
                             timeout=TIMEOUT, allow_redirects=False)
            if r.status_code in (200,201,204,301,302,401,403,500):
                return (url, r.status_code, len(r.content))
        except Exception:
            pass
        return None
    with cf.ThreadPoolExecutor(max_workers=20) as ex:
        for res in ex.map(check, path_list):
            if res:
                found.append({"url": res[0], "code": res[1], "size": res[2]})
                log(f"[+] {res[1]} {res[2]:>6}B  {res[0]}")
    return found

def headers_tech(url, log):
    out = {"tech": [], "headers": {}}
    try:
        r = requests.get(url, headers={"User-Agent": UA},
                         timeout=TIMEOUT, allow_redirects=True)
    except Exception as e:
        log(f"[!] request failed: {e}")
        return out
    log(f"[status] {r.status_code}")
    for k, v in r.headers.items():
        log(f"  {k}: {v}")
    server = r.headers.get("Server", "").lower()
    powered = r.headers.get("X-Powered-By", "").lower()
    body = r.text.lower()
    sig = {"wordpress": "wp-content" in body or "wordpress" in body,
        "drupal": "drupal" in body, "joomla": "joomla" in body,
        "nginx": "nginx" in server, "apache": "apache" in server,
        "php": "php" in powered or ".php" in body,
        "react": "__react" in body or "react" in body,
        "next.js": "_next/static" in body, "vue": "vue" in body,
        "laravel": "laravel" in body or "csrf-token" in body,
        "cloudflare": "cloudflare" in server or "cf-ray" in r.headers}
    for name, hit in sig.items():
        if hit: out["tech"].append(name)
    log(f"[tech] {', '.join(out['tech']) if out['tech'] else 'unknown'}")
    out["headers"] = dict(r.headers)
    return out

def run_job(job_id, target, modes):
    job = JOBS[job_id]
    def log(line): job["log"].append(line)
    try:
        parsed = urlparse(target if "://" in target else f"http://{target}")
        host = parsed.hostname
        url = target if "://" in target else f"http://{target}"
        log(f"[*] target: {host}  modes: {','.join(modes)}")
        result = {}
        if "ports" in modes:
            log("[*] port scan")
            result["ports"] = portscan(host, COMMON_PORTS, log)
        if "subs" in modes and host.count(".") == 1:
            log(f"[*] subdomain enum: {host}")
            result["subs"] = subenum(host, log)
        if "dirs" in modes:
            log("[*] dir brute")
            result["dirs"] = dirb(url, DIRS, log)
        if "tech" in modes:
            log("[*] headers + tech")
            result["tech"] = headers_tech(url, log)
        job["result"] = result
        job["status"] = "done"
        log("[*] finished")
    except Exception as e:
        job["status"] = "error"
        log(f"[!] {e}")

@app.route("/")
def index():
    return render_template_string(PANEL_HTML)

@app.route("/scan", methods=["POST"])
def scan():
    data = request.json
    target = data.get("target", "").strip()
    modes = data.get("modes", [])
    if not target or not modes:
        return jsonify({"error": "target + at least one mode required"}), 400
    job_id = str(int(time.time() * 1000))
    JOBS[job_id] = {"status": "running", "log": [], "result": {}, "target": target}
    threading.Thread(target=run_job, args=(job_id, target, modes), daemon=True).start()
    return jsonify({"job_id": job_id})

@app.route("/log/<job_id>")
def log(job_id):
    job = JOBS.get(job_id)
    if not job:
        return jsonify({"error": "no such job"}), 404
    return jsonify({"status": job["status"], "log": job["log"], "result": job["result"]})

PANEL_HTML = r"""
<!doctype html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Recon Panel</title>
<style>
  body{margin:0;background:#0a0a0c;color:#d0d0d0;font:14px/1.4 monospace;padding:16px}
  h1{color:#5f5;font-size:18px;margin:0 0 16px}
  .row{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}
  input[type=text]{flex:1;min-width:200px;background:#141418;border:1px solid #2a2a30;
    color:#d0d0d0;padding:10px;border-radius:4px;font:inherit}
  button{background:#1a3a1a;border:1px solid #3a6a3a;color:#8f8;padding:10px 16px;
    border-radius:4px;font:inherit;cursor:pointer}
  button:hover{background:#2a4a2a}
  label{display:inline-flex;align-items:center;gap:4px;padding:6px 10px;
    background:#141418;border:1px solid #2a2a30;border-radius:4px;cursor:pointer}
  label.on{border-color:#3a6a3a;background:#1a2a1a;color:#8f8}
  #log{background:#0f0f12;border:1px solid #2a2a30;border-radius:4px;padding:12px;
    height:55vh;overflow:auto;white-space:pre-wrap;word-break:break-all;font-size:12px}
  #status{color:#888;font-size:12px;margin-bottom:8px}
</style></head><body>
<h1>Recon Panel</h1>
<div class="row">
  <input id="target" type="text" placeholder="https://target.com  or  target.com">
</div>
<div class="row" id="modes">
  <label data-m="ports">ports</label>
  <label data-m="subs">subdomains</label>
  <label data-m="dirs">dir brute</label>
  <label data-m="tech">headers/tech</label>
</div>
<div class="row">
  <button onclick="startScan()">run</button>
  <button onclick="document.getElementById('log').textContent=''">clear</button>
</div>
<div id="status">idle</div>
<div id="log"></div>
<script>
const sel = new Set();
document.querySelectorAll('#modes label').forEach(el=>{
  el.onclick=()=>{
    const m = el.dataset.m;
    if(sel.has(m)){sel.delete(m);el.classList.remove('on');}
    else{sel.add(m);el.classList.add('on');}
  };
});
const logEl = document.getElementById('log');
const statusEl = document.getElementById('status');
function appendLine(s){ logEl.textContent += s + '\n'; logEl.scrollTop = logEl.scrollHeight; }
async function startScan(){
  const target = document.getElementById('target').value.trim();
  if(!target){alert('target required');return;}
  if(sel.size===0){alert('pick at least one mode');return;}
  logEl.textContent='';
  statusEl.textContent='starting...';
  const r = await fetch('/scan',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({target,modes:[...sel]})}).then(r=>r.json());
  if(r.error){statusEl.textContent='error: '+r.error;return;}
  const jobId = r.job_id;
  statusEl.textContent='running job '+jobId;
  let seen = 0;
  const tick = async ()=>{
    const s = await fetch('/log/'+jobId).then(r=>r.json());
    if(s.log.length > seen){
      for(let i=seen;i<s.log.length;i++) appendLine(s.log[i]);
      seen = s.log.length;
    }
    statusEl.textContent = 'job '+jobId+' — '+s.status;
    if(s.status==='running') setTimeout(tick,500);
  };
  tick();
}
</script></body></html>
"""

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False, threaded=True)
