"""DNS records, WHOIS / IP info and SSL/TLS screens."""
from urllib.parse import urlparse

from rich.text import Text

from ...core import parse_target, resolve_host
from ...modules import dnsinfo, tlsinfo, whois
from .. import theme
from .base import (Outcome, Screen, ask_step, check_mark, console, found_line, indent,
                   kv_panel, report_outcome, result_table, run_single, run_tracked,
                   show_list, validate_domain, validate_host, yes_no_step)


# ── DNS ──────────────────────────────────────────────────────────────────────

def run_dns(domain, timeout, axfr):
    total = len(dnsinfo.RECORD_TYPES) + 1
    run = run_tracked(
        "Querying records", total,
        lambda progress: dnsinfo.records(domain, timeout, progress=lambda item: progress(item if item[1] else None)),
        lambda item: found_line(Text.assemble((f"{item[0]:<6}", "accent"), (f" {len(item[1])} record(s)", "text"))),
    )
    if not report_outcome(run, "records"):
        return Outcome.from_run(run)
    data = run.value or {"domain": domain, "records": {}, "spf": [], "dmarc": [], "errors": {}}
    table = result_table(("TYPE", {"style": "accent", "no_wrap": True}),
                         ("VALUE", {"style": "text", "overflow": "fold"}))
    count = 0
    for rtype in dnsinfo.RECORD_TYPES:
        for value in data["records"].get(rtype, []):
            table.add_row(rtype, value)
            count += 1
    console.print()
    if count:
        console.print(indent(table))
    else:
        theme.warn("No records returned.")
    console.print()
    theme.ok(f"SPF: {data['spf'][0]}") if data["spf"] else theme.warn("No SPF record (v=spf1) — mail spoofing is easier.")
    theme.ok(f"DMARC: {data['dmarc'][0]}") if data["dmarc"] else theme.warn("No DMARC record at _dmarc." + domain)
    for rtype, err in data["errors"].items():
        theme.note(f"{rtype}: {err}")
    if axfr and not run.cancelled and data["records"].get("NS"):
        console.print()
        zrun = run_tracked(
            "Zone transfer (AXFR)", len(data["records"]["NS"]),
            lambda progress: dnsinfo.zone_transfer(domain, data["records"]["NS"], timeout + 2, progress=progress),
            lambda e: found_line(Text.assemble((e["nameserver"], "strong"),
                                               ("  ALLOWED — zone leaked" if e["allowed"] else f"  {e['note'] or 'refused'}",
                                                "err" if e["allowed"] else "muted")),
                                 style="err" if e["allowed"] else "faint"),
        )
        data["zone_transfer"] = zrun.value or []
        leaked = [e for e in data["zone_transfer"] if e["allowed"]]
        if leaked:
            theme.error(f"{len(leaked)} nameserver(s) allow zone transfer.")
            show_list("Names from the zone", leaked[0]["names"])
        elif zrun.value is not None:
            theme.ok("Zone transfer refused by every nameserver.")
    return Outcome.from_run(run, data, summary=f"{count} records")


class DnsScreen(Screen):
    key = "2"
    title = "DNS RECORDS"
    menu_label = "DNS Records"
    description = "A, AAAA, CNAME, MX, NS, TXT, SOA, CAA, SPF, DMARC and a zone-transfer test."

    def steps(self):
        return [ask_step("target", "Domain (e.g. example.com)", validate_domain),
                yes_no_step("axfr", "Test zone transfer (AXFR) on its nameservers?", default=True)]

    def summary(self, state):
        return [("Domain", parse_target(state["target"]).hostname),
                ("Records", ", ".join(dnsinfo.RECORD_TYPES) + ", SPF, DMARC"),
                ("AXFR test", "yes" if state["axfr"] else "no")]

    def execute(self, state):
        return run_dns(parse_target(state["target"]).hostname, 4.0, state["axfr"])


# ── WHOIS / IP ───────────────────────────────────────────────────────────────

def _ip_panel(info):
    rows = [("IP", info["ip"])]
    for key, label in (("reverse_dns", "Reverse DNS"), ("network", "Network"), ("range", "Range"),
                       ("org", "Organization"), ("asn", "ASN"), ("country", "Country"),
                       ("region", "Region"), ("city", "City")):
        if info.get(key):
            rows.append((label, info[key]))
    return kv_panel("IP & NETWORK", rows)


def run_whois(target, timeout=10.0):
    host = parse_target(target).hostname
    data = {"target": host}
    if whois.is_ip(host):
        run = run_single(f"Looking up {host}", lambda: whois.ip_info(host, timeout))
        if not report_outcome(run, ""):
            return Outcome.from_run(run)
        data["ip"] = run.value
        console.print(_ip_panel(run.value))
        return Outcome.from_run(run, data, summary=run.value.get("org") or "ip info")
    run = run_single(f"Registration data for {host}", lambda: whois.domain_info(host, timeout))
    if report_outcome(run, "") and run.value:
        d = run.value
        data["domain"] = d
        rows = [("Domain", d.get("domain", host)), ("Registrar", d.get("registrar") or "—"),
                ("Created", d.get("created") or "—"), ("Updated", d.get("updated") or "—"),
                ("Expires", d.get("expires") or "—"),
                ("Nameservers", "\n".join(d.get("nameservers") or []) or "—"),
                ("Status", "\n".join(d.get("status") or []) or "—")]
        if "dnssec" in d:
            rows.append(("DNSSEC", "signed" if d["dnssec"] else "not signed"))
        rows.append(("Source", d.get("source", "")))
        console.print(kv_panel("REGISTRATION", rows))
    try:
        ip = resolve_host(host)
    except RuntimeError:
        ip = None
    if ip and not run.cancelled:
        irun = run_single(f"Network owner of {ip}", lambda: whois.ip_info(ip, timeout))
        if irun.value:
            data["ip"] = irun.value
            console.print(_ip_panel(irun.value))
    summary = (data.get("domain") or {}).get("registrar") or "registration"
    return Outcome.from_run(run, data if len(data) > 1 else None, summary=summary[:30])


class WhoisScreen(Screen):
    key = "3"
    title = "WHOIS & IP INFO"
    menu_label = "WHOIS & IP Info"
    description = "Registrar, dates and nameservers (RDAP/WHOIS), plus IP owner, ASN and location."

    def steps(self):
        return [ask_step("target", "Domain or IP", validate_host)]

    def summary(self, state):
        host = parse_target(state["target"]).hostname
        return [("Target", host),
                ("Sources", "rdap.org, ipinfo.io" if whois.is_ip(host) else "RDAP → WHOIS, rdap.org, ipinfo.io")]

    def execute(self, state):
        return run_whois(state["target"])


# ── SSL / TLS ────────────────────────────────────────────────────────────────

def split_host_port(target, default=443):
    parsed = urlparse(target if "://" in target else "https://" + target)
    return parsed.hostname, parsed.port or default


def validate_tls_target(value):
    host, port = split_host_port(value)
    if not host:
        raise ValueError("Enter a host such as example.com or example.com:8443")
    return value


def run_tls(target, timeout=6.0, check_protocols=True):
    host, port = split_host_port(target)
    run = run_single(f"TLS handshake with {host}:{port}", lambda: tlsinfo.certificate(host, port, timeout))
    if not report_outcome(run, "") or not run.value:
        return Outcome.from_run(run)
    c = run.value
    days = c["days_left"]
    if days is None:
        expiry = Text("unknown", style="muted")
    elif days < 0:
        expiry = Text(f"{c['not_after']}  (EXPIRED {-days} days ago)", style="err")
    elif days < 30:
        expiry = Text(f"{c['not_after']}  ({days} days left)", style="warn")
    else:
        expiry = Text(f"{c['not_after']}  ({days} days left)", style="ok")
    trust = Text("valid chain and hostname", style="ok") if c["verified"] else \
        Text(f"NOT trusted: {c['verify_error']}", style="err")
    rows = [("Host", f"{host}:{port}"), ("Trust", trust),
            ("Subject", c["subject"] + (f"  ({c['subject_org']})" if c["subject_org"] else "")),
            ("Issuer", (c["issuer_org"] + " · " if c["issuer_org"] else "") + c["issuer"]
             + ("  [self-signed]" if c["self_signed"] else "")),
            ("Valid from", c["not_before"] or "—"), ("Expires", expiry),
            ("Protocol", c["protocol"]), ("Cipher", f"{c['cipher']} ({c['bits']} bits)" if c["bits"] else c["cipher"]),
            ("Serial", c["serial"] or "—")]
    console.print(kv_panel("CERTIFICATE", rows))
    show_list("Names covered (SAN)", c["sans"], style="accent")
    data = {"certificate": c}
    if check_protocols and not run.cancelled:
        prun = run_single("Testing protocol versions", lambda: tlsinfo.protocols(host, port, timeout))
        if prun.value:
            data["protocols"] = prun.value
            table = result_table(("VERSION", {"style": "strong", "no_wrap": True}),
                                 ("SERVER", {"no_wrap": True}))
            for p in prun.value:
                old = p["version"] in ("TLSv1.0", "TLSv1.1")
                style = {"accepted": "warn" if old else "ok", "rejected": "muted" if not old else "ok",
                         "untested": "faint"}[p["status"]]
                label = p["status"] + ("  (outdated, should be off)" if old and p["status"] == "accepted" else "")
                if p["status"] == "untested":
                    label = "untested (not supported by this device's OpenSSL)"
                table.add_row(p["version"], Text(label, style=style))
            console.print()
            console.print(indent(table))
    return Outcome.from_run(run, data, summary=f"{days}d left" if days is not None else "cert")


class TlsScreen(Screen):
    key = "4"
    title = "SSL/TLS INSPECTOR"
    menu_label = "SSL/TLS Inspector"
    description = "Certificate trust, expiry, issuer, SANs, cipher and accepted TLS versions."

    def steps(self):
        return [ask_step("target", "Host[:port] (default port 443)", validate_tls_target),
                yes_no_step("protocols", "Test which TLS versions are accepted?", default=True)]

    def summary(self, state):
        host, port = split_host_port(state["target"])
        return [("Host", f"{host}:{port}"), ("Protocol test", "yes" if state["protocols"] else "no")]

    def execute(self, state):
        return run_tls(state["target"], check_protocols=state["protocols"])


__all__ = ["DnsScreen", "WhoisScreen", "TlsScreen", "run_dns", "run_whois", "run_tls", "check_mark"]
