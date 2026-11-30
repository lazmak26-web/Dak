"""Shared HTTP helpers."""
import requests

from ..core import UA, parse_target

MAX_BODY = 3 * 1024 * 1024  # bytes read from any single response


def normalize_url(target):
    url = target if "://" in target else "https://" + target
    return parse_target(url, require_url=True).geturl()


def get(url, timeout, headers=None, allow_redirects=True, method="GET", stream_limit=MAX_BODY):
    """Request with the tool's User-Agent. Raises RuntimeError on network errors."""
    hdrs = {"User-Agent": UA}
    hdrs.update(headers or {})
    try:
        response = requests.request(method, url, headers=hdrs, timeout=timeout,
                                    allow_redirects=allow_redirects, stream=True)
        body = b""
        for chunk in response.iter_content(65536):
            body += chunk
            if len(body) >= stream_limit:
                break
        response._content = body
        response._content_consumed = True
        response.close()
        return response
    except requests.RequestException as exc:
        raise RuntimeError(f"{_host(url)}: {_short(exc)}") from exc


def _host(url):
    from urllib.parse import urlparse
    return urlparse(url).netloc or url


def _short(exc):
    """A readable reason instead of requests' nested reprs."""
    if isinstance(exc, requests.exceptions.ProxyError):
        return "the network proxy refused the connection"
    if isinstance(exc, requests.exceptions.SSLError):
        return "TLS/SSL error (bad or untrusted certificate)"
    if isinstance(exc, (requests.exceptions.ConnectTimeout, requests.exceptions.ReadTimeout)):
        return "timed out"
    if isinstance(exc, requests.exceptions.TooManyRedirects):
        return "too many redirects"
    text = str(exc)
    if isinstance(exc, requests.exceptions.ConnectionError):
        lowered = text.lower()
        if "name or service not known" in lowered or "nodename nor servname" in lowered \
                or "getaddrinfo failed" in lowered or "no address associated" in lowered:
            return "host name could not be resolved"
        if "connection refused" in lowered:
            return "connection refused"
        if "network is unreachable" in lowered:
            return "network is unreachable"
        return "could not connect"
    return text[:160]


def set_cookie_headers(response):
    """Raw Set-Cookie header values (requests merges them otherwise)."""
    raw = getattr(response, "raw", None)
    headers = getattr(raw, "headers", None)
    if headers is not None and hasattr(headers, "get_all"):
        return headers.get_all("Set-Cookie") or []
    if headers is not None and hasattr(headers, "getlist"):
        return headers.getlist("Set-Cookie")
    value = response.headers.get("Set-Cookie")
    return [value] if value else []
