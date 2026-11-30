"""DNS records, SPF/DMARC, and zone transfer (AXFR) checks."""
import dns.exception
import dns.query
import dns.resolver
import dns.zone

from ..core import _resolver

RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"]


def _lookup(name, rtype, timeout):
    try:
        answer = _resolver().resolve(name, rtype, lifetime=timeout)
        return [r.to_text() for r in answer], None
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return [], None
    except dns.resolver.NoNameservers:
        return [], "no nameserver answered"
    except dns.exception.Timeout:
        return [], "timed out"
    except dns.exception.DNSException as exc:
        return [], str(exc) or exc.__class__.__name__


def records(domain, timeout=4.0, progress=None):
    """Look up common record types plus SPF and DMARC.

    Returns {"records": {type: [values]}, "spf": [...], "dmarc": [...], "errors": {type: msg}}.
    Raises RuntimeError if the domain does not exist.
    """
    domain = domain.strip().strip(".")
    try:
        _resolver().resolve(domain, "SOA", lifetime=timeout)
    except dns.resolver.NXDOMAIN:
        raise RuntimeError(f"{domain} does not exist (NXDOMAIN)") from None
    except dns.exception.DNSException:
        pass  # SOA may live on the parent; carry on with the other types
    result = {"domain": domain, "records": {}, "spf": [], "dmarc": [], "errors": {}}
    for rtype in RECORD_TYPES:
        values, error = _lookup(domain, rtype, timeout)
        result["records"][rtype] = values
        if error:
            result["errors"][rtype] = error
        if progress:
            progress((rtype, values))
    result["spf"] = [v.strip('"') for v in result["records"]["TXT"] if "v=spf1" in v.lower()]
    dmarc, error = _lookup(f"_dmarc.{domain}", "TXT", timeout)
    result["dmarc"] = [v.replace('" "', "").strip('"') for v in dmarc if "v=dmarc1" in v.lower()]
    if error:
        result["errors"]["DMARC"] = error
    if progress:
        progress(("DMARC", result["dmarc"]))
    return result


def zone_transfer(domain, nameservers, timeout=6.0, progress=None):
    """Try AXFR against each nameserver. A server that answers with the zone is a
    misconfiguration worth reporting. Returns a list of per-server results."""
    out = []
    for ns in nameservers:
        host = ns.rstrip(".")
        entry = {"nameserver": host, "allowed": False, "records": 0, "names": [], "note": ""}
        try:
            ips = [r.to_text() for r in _resolver().resolve(host, "A", lifetime=timeout)]
        except dns.exception.DNSException:
            entry["note"] = "could not resolve nameserver"
            out.append(entry)
            if progress:
                progress(entry)
            continue
        try:
            zone = dns.zone.from_xfr(dns.query.xfr(ips[0], domain, lifetime=timeout, timeout=timeout))
            names = sorted(str(n) for n in zone.nodes.keys())
            entry.update(allowed=True, records=len(names), names=names[:200])
        except Exception as exc:  # refused, timeout, connection reset...
            entry["note"] = "refused" if "refused" in str(exc).lower() or not str(exc) else str(exc)[:80]
        out.append(entry)
        if progress:
            progress(entry)
    return out


def wildcard_ips(domain, timeout=4.0):
    """IPs a random, surely-nonexistent subdomain resolves to (wildcard DNS),
    or an empty set. Results pointing only at these IPs are likely false."""
    import uuid
    label = f"leak3rs-{uuid.uuid4().hex[:10]}.{domain}"
    values, _ = _lookup(label, "A", timeout)
    return set(values)
