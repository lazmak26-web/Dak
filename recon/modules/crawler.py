"""Same-site crawler: links, scripts, forms, emails, HTML comments, and
endpoint-looking strings inside JavaScript files."""
import re
from collections import deque
from html.parser import HTMLParser
from urllib.parse import urldefrag, urljoin, urlparse

from . import http

EMAIL = re.compile(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,24}", re.I)
# Quoted strings that look like API paths or URLs inside JavaScript.
JS_ENDPOINT = re.compile(r"[\"'`]((?:https?://[^\"'`\s]{4,200})|(?:/(?:api|v\d|graphql|rest|auth|admin|internal|user|account)[^\"'`\s<>]{0,150}))[\"'`]", re.I)
SKIP_EXT = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".woff", ".woff2",
            ".ttf", ".eot", ".mp4", ".mp3", ".pdf", ".zip", ".css")


class _Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.scripts, self.forms, self.comments = [], [], [], []
        self._form = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("a", "link", "area") and a.get("href"):
            self.links.append(a["href"])
        elif tag in ("iframe", "frame") and a.get("src"):
            self.links.append(a["src"])
        elif tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "GET").upper(), "inputs": []}
            self.forms.append(self._form)
        elif tag in ("input", "select", "textarea") and self._form is not None and a.get("name"):
            self._form["inputs"].append(a["name"])

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None

    def handle_comment(self, data):
        text = " ".join(data.split())
        if len(text) > 3:
            self.comments.append(text[:160])


def crawl(start_url, depth=1, max_pages=40, timeout=6.0, scan_js=True, progress=None):
    """Breadth-first crawl of the start URL's host. ``progress`` gets each
    visited page dict."""
    start = http.normalize_url(start_url)
    host = urlparse(start).hostname
    seen, queue = {start}, deque([(start, 0)])
    pages, internal, external, scripts, emails = [], set(), set(), set(), set()
    forms, comments, endpoints = [], [], set()
    while queue and len(pages) < max_pages:
        url, level = queue.popleft()
        try:
            r = http.get(url, timeout)
        except RuntimeError as exc:
            page = {"url": url, "status": None, "error": str(exc)}
            pages.append(page)
            if progress:
                progress(page)
            continue
        page = {"url": url, "status": r.status_code, "type": r.headers.get("Content-Type", "").split(";")[0]}
        pages.append(page)
        if progress:
            progress(page)
        if "html" not in page["type"]:
            continue
        parser = _Page()
        try:
            parser.feed(r.text)
        except Exception:
            pass
        emails.update(e.lower() for e in EMAIL.findall(r.text) if not e.lower().endswith(SKIP_EXT))
        for form in parser.forms:
            form = dict(form, page=url, action=urljoin(r.url, form["action"]) if form["action"] else r.url)
            forms.append(form)
        comments.extend({"page": url, "text": c} for c in parser.comments[:20])
        for src in parser.scripts:
            scripts.add(urldefrag(urljoin(r.url, src))[0])
        for href in parser.links:
            if href.startswith(("mailto:", "tel:", "javascript:", "data:", "#")):
                if href.startswith("mailto:"):
                    emails.add(href[7:].split("?")[0].lower())
                continue
            absolute = urldefrag(urljoin(r.url, href))[0]
            target_host = urlparse(absolute).hostname
            if not target_host:
                continue
            if target_host == host:
                internal.add(absolute)
                if (absolute not in seen and level < depth
                        and not urlparse(absolute).path.lower().endswith(SKIP_EXT)):
                    seen.add(absolute)
                    queue.append((absolute, level + 1))
            else:
                external.add(target_host)
    if scan_js:
        for js in sorted(scripts)[:30]:
            if urlparse(js).hostname != host:
                continue
            try:
                body = http.get(js, timeout, stream_limit=1_500_000).text
            except RuntimeError:
                continue
            for match in JS_ENDPOINT.findall(body):
                endpoints.add(match[:200])
    return {
        "start": start,
        "pages": pages,
        "internal_links": sorted(internal),
        "external_hosts": sorted(external),
        "scripts": sorted(scripts),
        "emails": sorted(emails),
        "forms": forms,
        "comments": comments[:60],
        "js_endpoints": sorted(endpoints),
    }
