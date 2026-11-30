"""Passive sources: certificate transparency (crt.sh) and the Wayback Machine.
Neither touches the target itself."""
from urllib.parse import urlparse

from . import http

INTERESTING_EXT = (".js", ".json", ".php", ".asp", ".aspx", ".jsp", ".xml", ".txt", ".log",
                   ".bak", ".old", ".sql", ".zip", ".tar", ".gz", ".env", ".config", ".conf",
                   ".yml", ".yaml", ".ini", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".csv")


def crtsh(domain, timeout=30.0):
    """Hostnames under ``domain`` seen in certificate transparency logs."""
    domain = domain.lower().strip(".")
    r = http.get(f"https://crt.sh/?q=%25.{domain}&output=json", timeout)
    if r.status_code >= 400:
        raise RuntimeError(f"crt.sh returned HTTP {r.status_code} (it is often busy; try again)")
    try:
        rows = r.json()
    except ValueError:
        raise RuntimeError("crt.sh returned an unreadable answer (it is often busy; try again)") from None
    names = set()
    for row in rows:
        for name in str(row.get("name_value", "")).splitlines():
            name = name.strip().lower().lstrip("*.").strip(".")
            if name == domain or name.endswith("." + domain):
                names.add(name)
    return sorted(names)


def wayback(domain, limit=1000, timeout=30.0):
    """Archived URLs for ``domain`` and its subdomains (one per unique URL)."""
    params = (f"url=*.{domain}/*&output=json&fl=original,statuscode,mimetype,timestamp"
              f"&collapse=urlkey&limit={int(limit)}")
    r = http.get(f"https://web.archive.org/cdx/search/cdx?{params}", timeout)
    if r.status_code >= 400:
        raise RuntimeError(f"Wayback Machine returned HTTP {r.status_code}")
    try:
        rows = r.json()
    except ValueError:
        raise RuntimeError("Wayback Machine returned an unreadable answer") from None
    urls = []
    for row in rows[1:] if rows and rows[0] and rows[0][0] == "original" else rows:
        original, status, mime, stamp = (list(row) + ["", "", "", ""])[:4]
        urls.append({"url": original, "status": status, "type": mime, "date": stamp[:8]})
    return urls


def classify_urls(urls):
    """Split archived URLs into useful groups."""
    params, files, hosts = [], [], set()
    for item in urls:
        parsed = urlparse(item["url"])
        hosts.add((parsed.hostname or "").lower())
        if parsed.query:
            params.append(item["url"])
        if parsed.path.lower().endswith(INTERESTING_EXT):
            files.append(item["url"])
    return {"with_params": params, "interesting_files": files, "hosts": sorted(h for h in hosts if h)}
