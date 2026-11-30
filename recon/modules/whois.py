"""Domain registration (RDAP, falling back to classic WHOIS) and IP/ASN info."""
import ipaddress
import re
import socket

from . import http

RDAP = "https://rdap.org"


def is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _vcard_name(entity):
    for item in (entity.get("vcardArray") or [None, []])[1]:
        if item and item[0] == "fn":
            return item[3]
    return entity.get("handle", "")


def _events(data):
    return {e.get("eventAction"): (e.get("eventDate") or "")[:10] for e in data.get("events", [])}


def rdap_domain(domain, timeout=10.0):
    r = http.get(f"{RDAP}/domain/{domain}", timeout, headers={"Accept": "application/rdap+json"})
    if r.status_code == 404:
        return None
    if r.status_code >= 400:
        raise RuntimeError(f"RDAP returned HTTP {r.status_code}")
    data = r.json()
    events = _events(data)
    registrar = next((_vcard_name(e) for e in data.get("entities", [])
                      if "registrar" in e.get("roles", [])), "")
    return {
        "source": "RDAP",
        "domain": data.get("ldhName", domain).lower(),
        "registrar": registrar,
        "created": events.get("registration", ""),
        "updated": events.get("last changed", ""),
        "expires": events.get("expiration", ""),
        "status": data.get("status", []),
        "nameservers": [ns.get("ldhName", "").lower() for ns in data.get("nameservers", [])],
        "dnssec": bool((data.get("secureDNS") or {}).get("delegationSigned")),
    }


def _whois_query(server, query, timeout):
    with socket.create_connection((server, 43), timeout=timeout) as s:
        s.sendall((query + "\r\n").encode())
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
            if sum(len(c) for c in chunks) > 200_000:
                break
    return b"".join(chunks).decode("utf-8", "ignore")


_FIELDS = {
    "registrar": r"^\s*(?:registrar|sponsoring registrar|registrar name)\s*:\s*(.+)$",
    "created": r"^\s*(?:creation date|created(?: on)?|registered(?: on)?|domain registration date)\s*:\s*(.+)$",
    "updated": r"^\s*(?:updated date|last[- ]updated?(?: on)?|changed|last modified)\s*:\s*(.+)$",
    "expires": r"^\s*(?:registry expiry date|expir\w*(?: date| on)?|paid-till|renewal date)\s*:\s*(.+)$",
}


def whois_domain(domain, timeout=10.0):
    """Classic WHOIS: ask IANA for the TLD's server, then query it."""
    tld = domain.rsplit(".", 1)[-1]
    iana = _whois_query("whois.iana.org", tld, timeout)
    match = re.search(r"^whois:\s*(\S+)", iana, re.M | re.I)
    if not match:
        raise RuntimeError(f"No WHOIS server known for .{tld}")
    raw = _whois_query(match.group(1), domain, timeout)
    info = {"source": f"WHOIS ({match.group(1)})", "domain": domain, "status": [], "nameservers": []}
    for key, pattern in _FIELDS.items():
        found = re.search(pattern, raw, re.M | re.I)
        info[key] = found.group(1).strip()[:60] if found else ""
    info["nameservers"] = sorted({m.lower().rstrip(".") for m in
                                  re.findall(r"^\s*(?:name server|nserver|nameserver)\s*:\s*(\S+)", raw, re.M | re.I)})
    info["status"] = sorted({m.split()[0] for m in re.findall(r"^\s*(?:domain )?status\s*:\s*(.+)$", raw, re.M | re.I)})
    info["raw"] = raw.strip()[:4000]
    return info


def domain_info(domain, timeout=10.0):
    """Registration data for a domain: RDAP first, then port-43 WHOIS."""
    errors = []
    try:
        data = rdap_domain(domain, timeout)
        if data:
            return data
    except (RuntimeError, ValueError) as exc:
        errors.append(f"RDAP: {exc}")
    try:
        return whois_domain(domain, timeout)
    except (OSError, RuntimeError) as exc:
        errors.append(f"WHOIS: {getattr(exc, 'strerror', None) or exc}")
    raise RuntimeError("; ".join(errors) or f"No registration data for {domain}")


def ip_info(ip, timeout=10.0):
    """Network owner via RDAP, plus geolocation/ASN from ipinfo.io when reachable."""
    info = {"ip": ip, "reverse_dns": "", "network": "", "range": "", "country": "",
            "org": "", "asn": "", "city": "", "region": "", "geo_source": ""}
    try:
        info["reverse_dns"] = socket.gethostbyaddr(ip)[0]
    except OSError:
        pass
    try:
        r = http.get(f"{RDAP}/ip/{ip}", timeout, headers={"Accept": "application/rdap+json"})
        if r.status_code < 400:
            data = r.json()
            info["network"] = data.get("name", "")
            if data.get("startAddress"):
                info["range"] = f"{data['startAddress']} - {data.get('endAddress', '')}"
            info["country"] = data.get("country", "")
            org = next((_vcard_name(e) for e in data.get("entities", [])
                        if {"registrant", "administrative"} & set(e.get("roles", []))), "")
            info["org"] = org
    except (RuntimeError, ValueError):
        pass
    try:
        r = http.get(f"https://ipinfo.io/{ip}/json", timeout)
        if r.status_code < 400:
            data = r.json()
            info["geo_source"] = "ipinfo.io"
            info["city"] = data.get("city", "")
            info["region"] = data.get("region", "")
            info["country"] = info["country"] or data.get("country", "")
            org = data.get("org", "")
            if org.startswith("AS"):
                info["asn"], _, name = org.partition(" ")
                info["org"] = info["org"] or name
    except (RuntimeError, ValueError):
        pass
    return info
