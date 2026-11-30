"""Banner grabbing for open ports, and subdomain takeover hints from CNAMEs."""
import re
import socket
import ssl

import dns.exception

from ..core import _resolver

TLS_PORTS = {443, 465, 636, 853, 990, 993, 995, 2083, 2087, 4443, 5986, 8443, 9443}
HTTP_PORTS = {80, 81, 591, 2082, 2086, 3000, 5000, 7001, 8000, 8008, 8080, 8081, 8088, 8888, 9000, 9090}


def _exchange(host, port, timeout, tls, probe):
    """Connect (optionally TLS), wait briefly for a greeting, else send ``probe``."""
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=host)
        data = b""
        if probe is None:
            sock.settimeout(min(timeout, 2.0))
            try:
                data = sock.recv(1024)
            except socket.timeout:
                data = b""
        else:
            sock.settimeout(timeout)
            sock.sendall(probe)
            data = sock.recv(1024)
        return data
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _clean(data):
    text = data.decode("utf-8", "ignore")
    if text.startswith("HTTP/"):
        status = text.splitlines()[0].strip()
        server = re.search(r"^server:\s*(.+)$", text, re.I | re.M)
        return status + (f" · {server.group(1).strip()}" if server else "")
    return " ".join("".join(ch if ch.isprintable() else " " for ch in text).split())[:90]


def grab_banner(host, port, timeout=3.0):
    """What a service says: its greeting (SSH, FTP, SMTP…), else its answer to an
    HTTP HEAD, over plain TCP and then TLS. '' if it stays silent."""
    head = f"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: leak3rs\r\n\r\n".encode()
    if port in TLS_PORTS:
        attempts = [(True, head)]
    elif port in HTTP_PORTS:
        attempts = [(False, head)]
    else:
        attempts = [(False, None), (False, head), (True, head)]
    for tls, probe in attempts:
        try:
            data = _exchange(host, port, timeout, tls, probe)
        except (OSError, ssl.SSLError):
            continue
        if data:
            text = _clean(data)
            if text:
                return text
    return ""


# CNAME suffix -> service known to allow takeover when the resource is unclaimed.
TAKEOVER_SERVICES = {
    "github.io": "GitHub Pages", "herokuapp.com": "Heroku", "herokudns.com": "Heroku",
    "s3.amazonaws.com": "AWS S3", "s3-website": "AWS S3 website", "cloudfront.net": "CloudFront",
    "azurewebsites.net": "Azure App Service", "cloudapp.net": "Azure", "cloudapp.azure.com": "Azure",
    "trafficmanager.net": "Azure Traffic Manager", "blob.core.windows.net": "Azure Blob",
    "azureedge.net": "Azure CDN", "myshopify.com": "Shopify", "ghost.io": "Ghost",
    "pantheonsite.io": "Pantheon", "readme.io": "ReadMe", "surge.sh": "Surge",
    "bitbucket.io": "Bitbucket", "wordpress.com": "WordPress.com", "fastly.net": "Fastly",
    "netlify.app": "Netlify", "netlify.com": "Netlify", "vercel.app": "Vercel",
    "zendesk.com": "Zendesk", "helpscoutdocs.com": "Help Scout", "unbouncepages.com": "Unbounce",
    "webflow.io": "Webflow", "fly.dev": "Fly.io", "agilecrm.com": "Agile CRM",
}


def cname_of(name, timeout=4.0):
    try:
        answer = _resolver().resolve(name, "CNAME", lifetime=timeout)
        return answer[0].target.to_text().rstrip(".")
    except dns.exception.DNSException:
        return ""


def takeover_hint(name, timeout=4.0):
    """If ``name`` CNAMEs to a service often abused for takeovers, say which.
    This is a hint to verify manually, not a confirmed vulnerability."""
    target = cname_of(name, timeout)
    if not target:
        return None
    for suffix, service in TAKEOVER_SERVICES.items():
        if suffix in target.lower():
            return {"name": name, "cname": target, "service": service}
    return None
