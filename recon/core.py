"""Reusable reconnaissance routines for authorized testing."""
import concurrent.futures as cf
import socket
from urllib.parse import urljoin, urlparse
import requests
import dns.resolver

TIMEOUT = 4
UA = "ReconCLI/1.0 (authorized security testing)"
COMMON_PORTS = [21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1723,3306,3389,5432,5900,5985,6379,8000,8008,8080,8081,8443,8888,9000,9090,10000,27017]
SUBS = ["www","mail","ftp","webmail","smtp","pop","ns1","ns2","dev","test","api","admin","portal","vpn","remote","staging","beta","m","app","shop","blog","cdn","static","assets","img","media","docs","git","jenkins","ci","db","mysql","redis","monitor","grafana","kibana"]
DIRS = ["admin","login","dashboard","api","v1","v2","config","backup","robots.txt","wp-admin","phpmyadmin","server-status","uploads","files","download","user","users","test","dev","staging","private","console","debug"]

def parse_target(target, require_url=False):
    value = target.strip()
    if not value:
        raise ValueError("Target cannot be empty")
    parsed = urlparse(value if "://" in value else ("https://" + value if require_url else "http://" + value))
    if parsed.scheme not in ("http", "https") and require_url:
        raise ValueError("Only http:// and https:// URLs are supported")
    if not parsed.hostname:
        raise ValueError("Invalid target hostname or URL")
    return parsed

def resolve_host(host):
    try:
        return socket.gethostbyname(host)
    except OSError as exc:
        raise RuntimeError(f"Could not resolve host {host}: {exc}") from exc

def scan_port(host, port, timeout=1.5):
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return int(port)
    except (OSError, ValueError):
        return None

def portscan(host, ports=COMMON_PORTS, workers=60, timeout=1.5, log=print):
    resolve_host(host)
    found = []
    with cf.ThreadPoolExecutor(max_workers=max(1, min(workers, 100))) as pool:
        futures = {pool.submit(scan_port, host, p, timeout): p for p in ports}
        for future in cf.as_completed(futures):
            port = future.result()
            if port:
                found.append(port)
                log(f"[+] {port}/tcp open")
    return sorted(found)

def subenum(domain, log=print):
    domain = domain.strip().strip(".")
    found = []
    for sub in SUBS:
        fqdn = f"{sub}.{domain}"
        try:
            answers = dns.resolver.resolve(fqdn, "A", lifetime=TIMEOUT)
            ips = [a.to_text() for a in answers]
            found.append({"sub": fqdn, "ips": ips})
            log(f"[+] {fqdn} -> {', '.join(ips)}")
        except Exception:
            continue
    return found

def dirb(base, path_list=DIRS, workers=20, timeout=TIMEOUT, log=print):
    parsed = parse_target(base, require_url=True)
    base_url = parsed.geturl()
    found = []
    def check(path):
        url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
        try:
            r = requests.get(url, headers={"User-Agent": UA}, timeout=timeout, allow_redirects=False)
            if r.status_code in (200,201,204,301,302,401,403,500):
                return {"url": url, "code": r.status_code, "size": len(r.content)}
        except requests.RequestException:
            pass
        return None
    with cf.ThreadPoolExecutor(max_workers=max(1, min(workers, 50))) as pool:
        for item in pool.map(check, path_list):
            if item:
                found.append(item)
                log(f"[+] {item['code']} {item['size']:>6}B  {item['url']}")
    return found

def headers_tech(url, timeout=TIMEOUT, log=print):
    parsed = parse_target(url, require_url=True)
    url = parsed.geturl()
    try:
        response = requests.get(url, headers={"User-Agent": UA}, timeout=timeout, allow_redirects=True)
    except requests.RequestException as exc:
        raise RuntimeError(f"HTTP request failed: {exc}") from exc
    headers = dict(response.headers)
    server = headers.get("Server", "").lower()
    powered = headers.get("X-Powered-By", "").lower()
    body = response.text.lower()
    signatures = {
        "wordpress": "wp-content" in body or "wordpress" in body,
        "drupal": "drupal" in body,
        "joomla": "joomla" in body,
        "nginx": "nginx" in server,
        "apache": "apache" in server,
        "php": "php" in powered or ".php" in body,
        "react": "__react" in body or "react" in body,
        "next.js": "_next/static" in body,
        "vue": "vue" in body,
        "laravel": "laravel" in body or "csrf-token" in body,
        "cloudflare": "cloudflare" in server or "cf-ray" in headers,
    }
    tech = [name for name, detected in signatures.items() if detected]
    log(f"[status] {response.status_code}")
    for key, value in headers.items():
        log(f"  {key}: {value}")
    log(f"[tech] {', '.join(tech) if tech else 'unknown'}")
    return {"status": response.status_code, "url": response.url, "tech": tech, "headers": headers}
