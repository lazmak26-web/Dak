"""Reusable reconnaissance routines for authorized testing."""
import concurrent.futures as cf
import os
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

_RESOLVER = None

def _resolver():
    """System DNS resolver. Termux has no /etc/resolv.conf, so fall back to
    $PREFIX/etc/resolv.conf there, then to public resolvers."""
    global _RESOLVER
    if _RESOLVER is None:
        try:
            _RESOLVER = dns.resolver.Resolver()
        except dns.resolver.NoResolverConfiguration:
            resolver = dns.resolver.Resolver(configure=False)
            conf = os.path.join(os.environ.get("PREFIX", ""), "etc", "resolv.conf")
            try:
                resolver.read_resolv_conf(conf)
            except (dns.resolver.NoResolverConfiguration, OSError):
                pass
            if not resolver.nameservers:
                resolver.nameservers = ["1.1.1.1", "8.8.8.8"]
            _RESOLVER = resolver
    return _RESOLVER

def _notify(progress, item):
    if progress is not None:
        progress(item)

def parse_ports(spec):
    """Parse "80,443,8000-8100" into a sorted list of unique ports.

    An empty value, "top" or "common" returns COMMON_PORTS; "top100", "web" and
    "all" are presets.
    """
    from .modules.wordlists import TOP_100_PORTS, WEB_PORTS
    value = (spec or "").strip().lower()
    if value in ("", "top", "common", "default"):
        return list(COMMON_PORTS)
    presets = {"top100": TOP_100_PORTS, "web": WEB_PORTS, "all": range(1, 65536)}
    if value in presets:
        return sorted(set(presets[value]))
    ports = set()
    try:
        for part in value.split(","):
            part = part.strip()
            if not part:
                continue
            if "-" in part:
                start, end = (int(x) for x in part.split("-", 1))
                if start > end:
                    start, end = end, start
                ports.update(range(start, end + 1))
            else:
                ports.add(int(part))
    except ValueError:
        raise ValueError("Ports must look like 80,443 or 1-1024") from None
    if not ports or any(p < 1 or p > 65535 for p in ports):
        raise ValueError("Ports must be between 1 and 65535")
    return sorted(ports)

def _run_pool(pool, futures, on_done):
    """Drain futures; on Ctrl+C or error, cancel pending work instead of waiting."""
    try:
        for future in cf.as_completed(futures):
            on_done(future)
    except BaseException:
        pool.shutdown(wait=False, cancel_futures=True)
        raise
    pool.shutdown(wait=True)

def portscan(host, ports=COMMON_PORTS, workers=60, timeout=1.5, log=print, progress=None):
    """Scan TCP ports. ``progress`` (optional) is called once per port with the
    open port number or None."""
    resolve_host(host)
    found = []
    pool = cf.ThreadPoolExecutor(max_workers=max(1, min(workers, 100)))
    futures = {pool.submit(scan_port, host, p, timeout): p for p in ports}
    def done(future):
        port = future.result()
        if port:
            found.append(port)
            log(f"[+] {port}/tcp open")
        _notify(progress, port)
    _run_pool(pool, futures, done)
    return sorted(found)

def resolve_name(fqdn):
    """A records for one name, or None."""
    try:
        answers = _resolver().resolve(fqdn, "A", lifetime=TIMEOUT)
        return {"sub": fqdn, "ips": [a.to_text() for a in answers]}
    except Exception:
        return None

def subenum(domain, log=print, progress=None, words=None, workers=1):
    """Resolve subdomain names (``words`` defaults to SUBS). ``progress``
    (optional) is called once per name with the result dict or None."""
    domain = domain.strip().strip(".")
    names = [f"{w.strip().strip('.')}.{domain}" for w in (words or SUBS) if w.strip()]
    found = []
    def handle(item):
        if item:
            found.append(item)
            log(f"[+] {item['sub']} -> {', '.join(item['ips'])}")
        _notify(progress, item)
    if workers <= 1:
        for fqdn in names:
            handle(resolve_name(fqdn))
        return found
    pool = cf.ThreadPoolExecutor(max_workers=min(workers, 100))
    futures = {pool.submit(resolve_name, fqdn): fqdn for fqdn in names}
    _run_pool(pool, futures, lambda f: handle(f.result()))
    order = {n: i for i, n in enumerate(names)}
    found.sort(key=lambda item: order[item["sub"]])
    return found

def dirb(base, path_list=DIRS, workers=20, timeout=TIMEOUT, log=print, progress=None):
    """Check paths under ``base``. ``progress`` (optional) is called once per path
    with the result dict or None."""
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
    pool = cf.ThreadPoolExecutor(max_workers=max(1, min(workers, 50)))
    order = {path: i for i, path in enumerate(path_list)}
    futures = {pool.submit(check, path): path for path in path_list}
    hits = []
    def done(future):
        item = future.result()
        if item:
            hits.append((order[futures[future]], item))
            log(f"[+] {item['code']} {item['size']:>6}B  {item['url']}")
        _notify(progress, item)
    _run_pool(pool, futures, done)
    found.extend(item for _, item in sorted(hits, key=lambda pair: pair[0]))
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
