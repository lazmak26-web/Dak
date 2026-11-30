"""HTTP security review: security headers, cookie flags, CORS, allowed methods,
information leaks, WAF/CDN fingerprints and a soft-404 baseline."""
import re
import uuid
from urllib.parse import urljoin

from . import http

SECURITY_HEADERS = [
    ("Strict-Transport-Security", "Forces HTTPS on returning visitors."),
    ("Content-Security-Policy", "Limits where scripts and content may load from."),
    ("X-Frame-Options", "Blocks clickjacking (or use CSP frame-ancestors)."),
    ("X-Content-Type-Options", "Stops MIME sniffing; expected value nosniff."),
    ("Referrer-Policy", "Controls how much of the URL leaks in Referer."),
    ("Permissions-Policy", "Restricts camera, microphone, geolocation and similar APIs."),
    ("Cross-Origin-Opener-Policy", "Isolates the page from cross-origin windows."),
]

LEAK_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version",
                "X-Generator", "X-Drupal-Cache", "X-Runtime", "X-Version", "Via"]


def headers_review(headers, url):
    lower = {k.lower(): v for k, v in headers.items()}
    rows = []
    for name, why in SECURITY_HEADERS:
        value = lower.get(name.lower(), "")
        present = bool(value)
        if name == "X-Frame-Options" and not present and "frame-ancestors" in lower.get("content-security-policy", ""):
            present, value = True, "(via CSP frame-ancestors)"
        if name == "Strict-Transport-Security" and not url.startswith("https://"):
            why = "Only meaningful over HTTPS."
        rows.append({"header": name, "present": present, "value": value, "why": why})
    leaks = [{"header": h, "value": lower[h.lower()]} for h in LEAK_HEADERS
             if lower.get(h.lower()) and (h != "Server" or re.search(r"\d", lower[h.lower()]))]
    score = sum(1 for r in rows if r["present"])
    return {"headers": rows, "leaks": leaks, "score": score, "total": len(rows)}


def cookies_review(set_cookies, https):
    out = []
    for raw in set_cookies:
        parts = [p.strip() for p in raw.split(";")]
        name = parts[0].split("=", 1)[0] if parts else "?"
        attrs = {p.split("=", 1)[0].lower(): (p.split("=", 1)[1] if "=" in p else "") for p in parts[1:]}
        issues = []
        if "secure" not in attrs and https:
            issues.append("no Secure")
        if "httponly" not in attrs:
            issues.append("no HttpOnly")
        if "samesite" not in attrs:
            issues.append("no SameSite")
        elif attrs["samesite"].lower() == "none" and "secure" not in attrs:
            issues.append("SameSite=None without Secure")
        out.append({"cookie": name, "secure": "secure" in attrs, "httponly": "httponly" in attrs,
                    "samesite": attrs.get("samesite", ""), "issues": issues})
    return out


def cors_check(url, timeout):
    """Does the server reflect an arbitrary Origin? One benign GET."""
    origin = "https://leak3rs-origin-check.example"
    r = http.get(url, timeout, headers={"Origin": origin})
    acao = r.headers.get("Access-Control-Allow-Origin", "")
    acac = r.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
    if acao == origin and acac:
        verdict = "reflects any origin WITH credentials (high risk)"
    elif acao == origin:
        verdict = "reflects any origin (review)"
    elif acao == "*":
        verdict = "allows all origins (*), no credentials"
    elif acao:
        verdict = f"restricted to {acao}"
    else:
        verdict = "no CORS headers"
    return {"allow_origin": acao, "allow_credentials": acac, "verdict": verdict,
            "risky": acao == origin}


def methods_check(url, timeout):
    try:
        r = http.get(url, timeout, method="OPTIONS", allow_redirects=False)
    except RuntimeError:
        return {"allow": [], "status": None, "risky": []}
    allow = [m.strip().upper() for m in r.headers.get("Allow", "").split(",") if m.strip()]
    risky = [m for m in allow if m in ("PUT", "DELETE", "TRACE", "CONNECT", "PATCH")]
    return {"allow": allow, "status": r.status_code, "risky": risky}


def audit(url, timeout=6.0):
    """Full HTTP security review of one URL."""
    url = http.normalize_url(url)
    r = http.get(url, timeout)
    return {
        "url": url,
        "final_url": r.url,
        "status": r.status_code,
        "https": r.url.startswith("https://"),
        "redirects_to_https": url.startswith("http://") and r.url.startswith("https://"),
        "headers_raw": dict(r.headers),
        "security": headers_review(r.headers, r.url),
        "cookies": cookies_review(http.set_cookie_headers(r), r.url.startswith("https://")),
        "cors": cors_check(url, timeout),
        "methods": methods_check(url, timeout),
    }


# ── WAF / CDN ────────────────────────────────────────────────────────────────
# (name, where, pattern): where is "header:<name>", "headers" (any header name),
# "cookie", "server" or "body". Patterns are lowercase regexes.
WAF_SIGNATURES = [
    ("Cloudflare", "header:server", r"cloudflare"),
    ("Cloudflare", "headers", r"^cf-ray$"),
    ("Cloudflare", "cookie", r"__cf_bm|__cfduid|cf_clearance"),
    ("Akamai", "headers", r"^x-akamai|^akamai-"),
    ("Akamai", "header:server", r"akamaighost|akamainetstorage"),
    ("AWS CloudFront", "headers", r"^x-amz-cf-(id|pop)$"),
    ("AWS CloudFront", "header:via", r"cloudfront"),
    ("AWS WAF / ELB", "cookie", r"awsalb|awselb"),
    ("AWS WAF / ELB", "headers", r"^x-amzn-(requestid|trace-id|waf)"),
    ("Imperva Incapsula", "cookie", r"incap_ses|visid_incap"),
    ("Imperva Incapsula", "headers", r"^x-iinfo$|^x-cdn$"),
    ("Sucuri", "headers", r"^x-sucuri-(id|cache)$"),
    ("Sucuri", "header:server", r"sucuri"),
    ("F5 BIG-IP", "cookie", r"^bigipserver|ts[0-9a-f]{6,}"),
    ("F5 BIG-IP", "header:server", r"big-?ip"),
    ("Fastly", "headers", r"^x-fastly|^fastly-"),
    ("Fastly", "header:via", r"varnish"),
    ("Azure Front Door", "headers", r"^x-azure-ref$"),
    ("Google Cloud", "header:via", r"google"),
    ("Google Cloud", "header:server", r"^gws$|google frontend|gse"),
    ("Vercel", "headers", r"^x-vercel-id$"),
    ("Netlify", "headers", r"^x-nf-request-id$"),
    ("DDoS-Guard", "header:server", r"ddos-guard"),
    ("StackPath", "headers", r"^x-sp-|^x-hw$"),
    ("Barracuda", "cookie", r"barra_counter_session"),
    ("ModSecurity", "header:server", r"mod_security|modsecurity"),
    ("Wordfence", "body", r"generated by wordfence|wordfence-"),
    ("Varnish", "headers", r"^x-varnish$"),
]

PROBE = "?leak3rs=%3Cscript%3Ealert(1)%3C%2Fscript%3E%27%20OR%201%3D1--%20../../etc/passwd"


def _match(response, set_cookies):
    hits = {}
    headers = {k.lower(): v.lower() for k, v in response.headers.items()}
    cookies = " ".join(set_cookies).lower()
    body = response.text[:200_000].lower() if response.content else ""
    for name, where, pattern in WAF_SIGNATURES:
        rx = re.compile(pattern)
        evidence = None
        if where == "headers":
            evidence = next((f"header {h}" for h in headers if rx.search(h)), None)
        elif where.startswith("header:"):
            h = where.split(":", 1)[1]
            if h in headers and rx.search(headers[h]):
                evidence = f"{h}: {headers[h][:40]}"
        elif where == "cookie":
            m = rx.search(cookies)
            evidence = f"cookie {m.group(0)}" if m else None
        elif where == "body" and rx.search(body):
            evidence = "page body"
        if evidence:
            hits.setdefault(name, []).append(evidence)
    return hits


def waf_detect(url, timeout=6.0, probe=False):
    """Fingerprint WAF/CDN from a normal request; with ``probe`` also send one
    request carrying a suspicious query string and compare the response."""
    url = http.normalize_url(url)
    normal = http.get(url, timeout)
    hits = _match(normal, http.set_cookie_headers(normal))
    result = {"url": url, "status": normal.status_code, "detected": [
        {"name": n, "evidence": ", ".join(sorted(set(e)))} for n, e in hits.items()],
        "probe": None}
    if probe:
        try:
            blocked = http.get(url.rstrip("/") + "/" + PROBE, timeout, allow_redirects=False)
            extra = _match(blocked, http.set_cookie_headers(blocked))
            for name, ev in extra.items():
                if name not in hits:
                    result["detected"].append({"name": name, "evidence": ", ".join(sorted(set(ev))) + " (probe)"})
            changed = blocked.status_code != normal.status_code and blocked.status_code in (403, 406, 429, 501, 503)
            result["probe"] = {"status": blocked.status_code, "blocked": changed}
        except RuntimeError as exc:
            result["probe"] = {"status": None, "blocked": True, "note": f"connection dropped: {exc}"}
    return result


def soft_404_baseline(url, timeout):
    """Response for a path that cannot exist, to filter catch-all pages."""
    probe = urljoin(url.rstrip("/") + "/", f"leak3rs-{uuid.uuid4().hex[:12]}")
    try:
        r = http.get(probe, timeout, allow_redirects=False)
        return {"code": r.status_code, "size": len(r.content)}
    except RuntimeError:
        return None
