"""Technology fingerprinting from one HTTP response: headers, cookies, meta
generator and page markers. Each hit carries its evidence and, when visible,
a version."""
import re

from . import http

# (name, category, source, regex). source: header:<name> | cookie | meta | body.
# A "(?P<v>...)" group captures a version.
SIGNATURES = [
    ("Nginx", "Web server", "header:server", r"nginx(?:/(?P<v>[\d.]+))?"),
    ("Apache", "Web server", "header:server", r"apache(?:/(?P<v>[\d.]+))?"),
    ("Microsoft IIS", "Web server", "header:server", r"microsoft-iis(?:/(?P<v>[\d.]+))?"),
    ("LiteSpeed", "Web server", "header:server", r"litespeed"),
    ("Caddy", "Web server", "header:server", r"caddy"),
    ("OpenResty", "Web server", "header:server", r"openresty(?:/(?P<v>[\d.]+))?"),
    ("Gunicorn", "Web server", "header:server", r"gunicorn(?:/(?P<v>[\d.]+))?"),
    ("Werkzeug", "Web server", "header:server", r"werkzeug(?:/(?P<v>[\d.]+))?"),
    ("Express", "Framework", "header:x-powered-by", r"express"),
    ("PHP", "Language", "header:x-powered-by", r"php(?:/(?P<v>[\d.]+))?"),
    ("PHP", "Language", "cookie", r"phpsessid"),
    ("ASP.NET", "Framework", "header:x-powered-by", r"asp\.net"),
    ("ASP.NET", "Framework", "header:x-aspnet-version", r"(?P<v>[\d.]+)"),
    ("ASP.NET", "Framework", "cookie", r"asp\.net_sessionid|\.aspxauth"),
    ("Java", "Language", "cookie", r"jsessionid"),
    ("Next.js", "Framework", "header:x-powered-by", r"next\.js(?: (?P<v>[\d.]+))?"),
    ("Next.js", "Framework", "body", r"/_next/static/"),
    ("Nuxt", "Framework", "body", r"/_nuxt/|window\.__nuxt__"),
    ("React", "JS library", "body", r"data-reactroot|__react|react-dom"),
    ("Vue.js", "JS library", "body", r"data-v-[0-9a-f]{8}|vue(?:\.min)?\.js"),
    ("Angular", "JS library", "body", r"ng-version=\"(?P<v>[\d.]+)\""),
    ("Svelte", "JS library", "body", r"svelte-[a-z0-9]{6}"),
    ("jQuery", "JS library", "body", r"jquery[.-](?P<v>\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js|jquery(?:\.min)?\.js"),
    ("Bootstrap", "UI framework", "body", r"bootstrap(?:\.min)?\.(?:css|js)"),
    ("Tailwind CSS", "UI framework", "body", r"tailwind"),
    ("Gatsby", "Framework", "body", r"___gatsby"),
    ("Laravel", "Framework", "cookie", r"laravel_session|xsrf-token"),
    ("Django", "Framework", "cookie", r"csrftoken|django"),
    ("CodeIgniter", "Framework", "cookie", r"ci_session"),
    ("Ruby on Rails", "Framework", "cookie", r"_session_id|_rails"),
    ("WordPress", "CMS", "meta", r"wordpress ?(?P<v>[\d.]+)?"),
    ("WordPress", "CMS", "body", r"/wp-content/|/wp-includes/"),
    ("Drupal", "CMS", "meta", r"drupal ?(?P<v>\d+)?"),
    ("Drupal", "CMS", "header:x-generator", r"drupal ?(?P<v>\d+)?"),
    ("Joomla", "CMS", "meta", r"joomla"),
    ("Ghost", "CMS", "meta", r"ghost ?(?P<v>[\d.]+)?"),
    ("Wix", "Site builder", "header:x-wix-request-id", r"."),
    ("Squarespace", "Site builder", "body", r"static\.squarespace\.com"),
    ("Webflow", "Site builder", "body", r"webflow\.(?:js|com)"),
    ("Shopify", "E-commerce", "header:x-shopid", r"."),
    ("Shopify", "E-commerce", "body", r"cdn\.shopify\.com"),
    ("Magento", "E-commerce", "cookie", r"frontend=|mage-cache"),
    ("PrestaShop", "E-commerce", "meta", r"prestashop"),
    ("WooCommerce", "E-commerce", "body", r"woocommerce"),
    ("Cloudflare", "CDN", "header:server", r"cloudflare"),
    ("Google Analytics", "Analytics", "body", r"googletagmanager\.com|google-analytics\.com"),
    ("Google Tag Manager", "Analytics", "body", r"gtm\.js"),
    ("reCAPTCHA", "Security", "body", r"google\.com/recaptcha|recaptcha/api\.js"),
    ("hCaptcha", "Security", "body", r"hcaptcha\.com"),
]

_META = re.compile(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", re.I)


def fingerprint_response(response, set_cookies):
    headers = {k.lower(): v for k, v in response.headers.items()}
    cookies = " ".join(set_cookies).lower()
    body = response.text[:500_000].lower() if response.content else ""
    meta = " ".join(m.lower() for m in _META.findall(body))
    found = {}
    for name, category, source, pattern in SIGNATURES:
        rx = re.compile(pattern, re.I)
        if source.startswith("header:"):
            h = source.split(":", 1)[1]
            text, label = headers.get(h, ""), f"{h} header"
        elif source == "cookie":
            text, label = cookies, "cookie"
        elif source == "meta":
            text, label = meta, "meta generator"
        else:
            text, label = body, "page source"
        m = rx.search(text) if text else None
        if not m:
            continue
        version = (m.groupdict().get("v") or "") if m.groupdict() else ""
        entry = found.setdefault(name, {"name": name, "category": category, "version": "", "evidence": []})
        if version and not entry["version"]:
            entry["version"] = version
        if label not in entry["evidence"]:
            entry["evidence"].append(label)
    return sorted(found.values(), key=lambda e: (e["category"], e["name"]))


def fingerprint(url, timeout=6.0):
    url = http.normalize_url(url)
    r = http.get(url, timeout)
    title = re.search(r"<title[^>]*>(.*?)</title>", r.text[:200_000], re.I | re.S)
    return {
        "url": url,
        "final_url": r.url,
        "status": r.status_code,
        "title": re.sub(r"\s+", " ", title.group(1)).strip()[:120] if title else "",
        "server": r.headers.get("Server", ""),
        "powered_by": r.headers.get("X-Powered-By", ""),
        "technologies": fingerprint_response(r, http.set_cookie_headers(r)),
    }
