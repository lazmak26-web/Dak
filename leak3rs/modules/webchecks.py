"""Low-impact web checks: forms, CSP policy quality, and public well-known files.

These checks make ordinary GET/HEAD requests only. They do not submit forms,
mutate data, brute-force paths, or attempt exploit payloads.
"""
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

from . import http


class _FormParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []
        self.current = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag.lower() == "form":
            self.current = {"action": attrs.get("action", ""),
                            "method": attrs.get("method", "get").lower(),
                            "fields": [], "issues": []}
            self.forms.append(self.current)
        elif self.current is not None and tag.lower() in ("input", "textarea", "select", "button"):
            self.current["fields"].append({"tag": tag.lower(), "type": attrs.get("type", ""),
                                           "name": attrs.get("name", "")})

    def handle_endtag(self, tag):
        if tag.lower() == "form":
            self.current = None


def inspect_forms(url, timeout=6.0):
    url = http.normalize_url(url)
    response = http.get(url, timeout)
    parser = _FormParser()
    parser.feed(response.text[:1_000_000])
    base = response.url
    for form in parser.forms:
        action = urljoin(base, form["action"] or base)
        parsed_action = urlparse(action)
        parsed_base = urlparse(base)
        if parsed_action.scheme != "https" and parsed_base.scheme == "https":
            form["issues"].append("form action is not HTTPS")
        if parsed_action.netloc and parsed_action.netloc.lower() != parsed_base.netloc.lower():
            form["issues"].append("form submits to an external host; verify it is trusted")
        if form["method"] not in ("get", "post"):
            form["issues"].append("unusual form method")
        form["action"] = action
    return {"url": base, "status": response.status_code, "form_count": len(parser.forms),
            "forms": parser.forms,
            "note": "Forms were inspected only; no form was submitted."}


def inspect_csp(url, timeout=6.0):
    url = http.normalize_url(url)
    response = http.get(url, timeout)
    policy = response.headers.get("Content-Security-Policy", "")
    directives = {}
    for part in policy.split(";"):
        bits = part.strip().split()
        if bits:
            directives[bits[0].lower()] = bits[1:]
    issues = []
    if not policy:
        issues.append("Content-Security-Policy header is missing")
    else:
        if "default-src" not in directives:
            issues.append("default-src directive is missing")
        for directive in ("script-src", "default-src", "style-src"):
            values = directives.get(directive, [])
            if "*" in values:
                issues.append(f"{directive} contains wildcard source *")
            if "'unsafe-inline'" in values and directive in ("script-src", "style-src"):
                issues.append(f"{directive} allows unsafe-inline")
            if "'unsafe-eval'" in values and directive == "script-src":
                issues.append("script-src allows unsafe-eval")
        if "object-src" not in directives:
            issues.append("object-src is not restricted")
        if "base-uri" not in directives:
            issues.append("base-uri is not restricted")
    return {"url": response.url, "status": response.status_code, "policy": policy,
            "directives": directives, "issues": issues,
            "note": "Heuristic review only; validate policy against application requirements."}


PUBLIC_PATHS = ["/.well-known/security.txt", "/robots.txt", "/sitemap.xml",
                "/manifest.json", "/openapi.json", "/swagger.json", "/api-docs"]


def check_public_endpoints(url, timeout=6.0):
    url = http.normalize_url(url)
    results = []
    for path in PUBLIC_PATHS:
        target = urljoin(url.rstrip("/") + "/", path.lstrip("/"))
        try:
            response = http.get(target, timeout, method="HEAD", allow_redirects=False)
            results.append({"path": path, "status": response.status_code,
                            "content_type": response.headers.get("Content-Type", ""),
                            "content_length": response.headers.get("Content-Length", "")})
        except RuntimeError as exc:
            results.append({"path": path, "status": None, "error": str(exc)})
    return {"url": url, "checked": len(results), "endpoints": results,
            "note": "HEAD requests only; response bodies were not downloaded."}
