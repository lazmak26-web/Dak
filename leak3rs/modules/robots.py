"""robots.txt, sitemaps and security.txt."""
import re
from urllib.parse import urljoin, urlparse

from . import http

LOC = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)


def _fetch(url, timeout):
    try:
        r = http.get(url, timeout, allow_redirects=True)
    except RuntimeError:
        return None
    if r.status_code != 200 or not r.content:
        return None
    return r


def discover(url, timeout=6.0, max_urls=500):
    base = http.normalize_url(url)
    root = f"{urlparse(base).scheme}://{urlparse(base).netloc}/"
    result = {"root": root, "robots": None, "disallow": [], "allow": [], "sitemaps": [],
              "sitemap_urls": [], "security_txt": None}
    robots = _fetch(urljoin(root, "robots.txt"), timeout)
    if robots is not None and "html" not in robots.headers.get("Content-Type", ""):
        result["robots"] = urljoin(root, "robots.txt")
        for line in robots.text.splitlines():
            key, _, value = line.partition(":")
            key, value = key.strip().lower(), value.split("#")[0].strip()
            if not value:
                continue
            if key == "disallow":
                result["disallow"].append(value)
            elif key == "allow":
                result["allow"].append(value)
            elif key == "sitemap":
                result["sitemaps"].append(value)
    result["disallow"] = sorted(set(result["disallow"]))
    result["allow"] = sorted(set(result["allow"]))
    if not result["sitemaps"]:
        result["sitemaps"] = [urljoin(root, "sitemap.xml")]
    queue, done = list(result["sitemaps"]), set()
    found_sitemaps = []
    while queue and len(done) < 10 and len(result["sitemap_urls"]) < max_urls:
        sm = queue.pop(0)
        if sm in done:
            continue
        done.add(sm)
        r = _fetch(sm, timeout)
        if r is None:
            continue
        found_sitemaps.append(sm)
        locs = LOC.findall(r.text)
        if "<sitemapindex" in r.text.lower():
            queue.extend(locs)
        else:
            result["sitemap_urls"].extend(locs[: max_urls - len(result["sitemap_urls"])])
    result["sitemaps"] = found_sitemaps
    for path in (".well-known/security.txt", "security.txt"):
        r = _fetch(urljoin(root, path), timeout)
        if r is not None and "html" not in r.headers.get("Content-Type", ""):
            contacts = re.findall(r"^contact:\s*(.+)$", r.text, re.M | re.I)
            result["security_txt"] = {"url": urljoin(root, path), "contacts": [c.strip() for c in contacts]}
            break
    return result
