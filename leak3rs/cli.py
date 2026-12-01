"""Command-line interface: the interactive dashboard when run without a
command, direct commands for scripting otherwise."""
import argparse
import json
import sys

from . import __version__
from .core import COMMON_PORTS, DIRS, SUBS, dirb, headers_tech, parse_ports, parse_target, portscan, subenum

BANNER = r"""  _     _____    _    _  _______ ____  ____
 | |   | ____|  / \  | |/ /___ /|  _ \/ ___|
 | |   |  _|   / _ \ | ' /  |_ \| |_) \___ \
 | |___| |___ / ___ \| . \ ___) |  _ < ___) |
 |_____|_____/_/   \_\_|\_\____/|_| \_\____/"""

ORIGINAL = ["ports", "subdomains", "dirs", "headers"]
ADDED = ["dns", "whois", "ssl", "wayback", "crawl", "robots", "audit", "tech", "waf", "forms", "csp", "exposure"]


def _plain(value, indent=0):
    pad = "  " * indent
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(item, (dict, list)) and item:
                print(f"{pad}{key}:")
                _plain(item, indent + 1)
            else:
                print(f"{pad}{key}: {item}")
    elif isinstance(value, list):
        if not value:
            print(f"{pad}(none)")
        for item in value:
            if isinstance(item, dict):
                print(pad + " | ".join(f"{k}: {v}" for k, v in item.items()))
            else:
                print(f"{pad}{item}")
    else:
        print(f"{pad}{value}")


def emit(data, as_json=False):
    if as_json:
        print(json.dumps(data, indent=2, ensure_ascii=False, default=str))
        return
    if isinstance(data, list):
        if not data:
            print("No results found.")
        else:
            for item in data:
                print(item if not isinstance(item, dict) else " | ".join(f"{k}: {v}" for k, v in item.items()))
    elif isinstance(data, dict) and any(isinstance(v, (dict, list)) for v in data.values()):
        _plain(data)
    elif isinstance(data, dict):
        for key, value in data.items():
            print(f"{key}: {value}")


def log(line):
    print(line, flush=True)


def common_options(parser):
    parser.add_argument("target", help="Target hostname or URL (only scan systems you own or have permission to test)")
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    parser.add_argument("--timeout", type=float, default=4.0, help="Request timeout in seconds (default: 4)")
    parser.add_argument("--threads", type=int, default=30, help="Maximum worker threads (default: 30)")
    parser.add_argument("-o", "--output", metavar="DIR", help="Also save a JSON + Markdown report in DIR")


def build_parser():
    parser = argparse.ArgumentParser(
        prog="leak3rs",
        description="LEAK3RS — for authorized security reconnaissance. "
                    "Run `leak3rs` with no command to open the interactive dashboard.",
    )
    parser.add_argument("--version", action="version", version=f"leak3rs {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    scan = sub.add_parser("scan", help="Run several modules")
    common_options(scan)
    scan.add_argument("--modules", default="ports,subdomains,dirs,headers",
                      help="Comma-separated: " + ",".join(ORIGINAL + ADDED))

    ports = sub.add_parser("ports", help="Scan TCP ports")
    common_options(ports)
    ports.add_argument("--ports", help="80,443 or 1-1024, or a preset: top, top100, web, all")
    ports.add_argument("--banners", action="store_true", help="Grab service banners from open ports")

    subs = sub.add_parser("subdomains", help="Find subdomains (wordlists and/or crt.sh)")
    common_options(subs)
    subs.add_argument("--extended", action="store_true", help="Use the extended built-in wordlist")
    subs.add_argument("--wordlist", metavar="FILE", help="Use a custom wordlist file")
    subs.add_argument("--crtsh", action="store_true", help="Add names from certificate transparency (crt.sh)")

    dirs = sub.add_parser("dirs", help="Check common paths")
    common_options(dirs)
    dirs.add_argument("--extended", action="store_true", help="Use the extended built-in path list")
    dirs.add_argument("--wordlist", metavar="FILE", help="Use a custom path list")
    dirs.add_argument("--ext", metavar="LIST", help="Extensions to add, e.g. php,bak")

    headers = sub.add_parser("headers", help="Inspect HTTP headers and identify common technologies")
    common_options(headers)

    dns_p = sub.add_parser("dns", help="DNS records, SPF/DMARC")
    common_options(dns_p)
    dns_p.add_argument("--axfr", action="store_true", help="Also test zone transfer on the nameservers")

    whois_p = sub.add_parser("whois", help="Domain registration (RDAP/WHOIS) or IP owner")
    common_options(whois_p)

    ssl_p = sub.add_parser("ssl", help="TLS certificate and accepted TLS versions")
    common_options(ssl_p)
    ssl_p.add_argument("--port", type=int, default=None, help="Port (default 443 or the one in the target)")

    wb = sub.add_parser("wayback", help="Archived URLs from the Wayback Machine")
    common_options(wb)
    wb.add_argument("--limit", type=int, default=1000, help="Maximum URLs (default 1000)")

    crawl = sub.add_parser("crawl", help="Crawl the site: links, JS endpoints, forms, emails")
    common_options(crawl)
    crawl.add_argument("--depth", type=int, default=2, help="Link levels to follow (default 2)")
    crawl.add_argument("--max-pages", type=int, default=40, help="Maximum pages (default 40)")

    robots_p = sub.add_parser("robots", help="robots.txt, sitemaps and security.txt")
    common_options(robots_p)

    audit = sub.add_parser("audit", help="Security headers, cookies, CORS, methods")
    common_options(audit)

    tech = sub.add_parser("tech", help="Technology fingerprint with versions")
    common_options(tech)

    waf = sub.add_parser("waf", help="Detect WAF / CDN")
    common_options(waf)
    waf.add_argument("--probe", action="store_true", help="Send one suspicious test request")

    forms = sub.add_parser("forms", help="Inspect forms on the page (read-only, never submits)")
    common_options(forms)

    csp = sub.add_parser("csp", help="Review the Content-Security-Policy header")
    common_options(csp)

    exposure = sub.add_parser("exposure", help="Check public well-known files (HEAD requests only)")
    common_options(exposure)
    return parser


def _run_module(module, args, host, url, output_log):
    """Run one module and return its JSON-able result."""
    if module == "ports":
        chosen = COMMON_PORTS
        if getattr(args, "ports", None):
            try:
                chosen = parse_ports(args.ports)
            except ValueError:
                raise ValueError("--ports must be ports like 80,443 or 1-1024 (1-65535), or top/top100/web/all") from None
        found = portscan(host, chosen, args.threads, min(args.timeout, 5), output_log)
        if getattr(args, "banners", False) and found:
            from .modules.services import grab_banner
            return [{"port": p, "banner": grab_banner(host, p, max(args.timeout, 2))} for p in found]
        return found
    if module == "subdomains":
        if host.count(".") < 1:
            raise ValueError("Provide a domain such as example.com for subdomain enumeration")
        from .modules import passive, wordlists
        words = []
        if getattr(args, "extended", False):
            words += wordlists.SUBS_EXTENDED
        if getattr(args, "wordlist", None):
            words += wordlists.load_wordlist(args.wordlist)
        if getattr(args, "crtsh", False):
            output_log("[*] Asking crt.sh")
            words += [n[: -(len(host) + 1)] for n in passive.crtsh(host) if n.endswith("." + host)]
        if not words:
            return subenum(host, output_log)
        return subenum(host, output_log, words=list(dict.fromkeys(words + SUBS)), workers=args.threads)
    if module == "dirs":
        from .modules import wordlists
        paths = DIRS
        if getattr(args, "extended", False):
            paths = wordlists.DIRS_EXTENDED
        if getattr(args, "wordlist", None):
            paths = wordlists.load_wordlist(args.wordlist)
        if getattr(args, "ext", None):
            paths = wordlists.with_extensions(paths, args.ext.split(","))
        return dirb(url, paths, args.threads, args.timeout, output_log)
    if module == "headers":
        return headers_tech(url, args.timeout, output_log)
    if module == "dns":
        from .modules import dnsinfo
        data = dnsinfo.records(host, args.timeout)
        if getattr(args, "axfr", False) and data["records"].get("NS"):
            data["zone_transfer"] = dnsinfo.zone_transfer(host, data["records"]["NS"], args.timeout + 2)
        return data
    if module == "whois":
        from .modules import whois
        if whois.is_ip(host):
            return whois.ip_info(host, max(args.timeout, 8))
        return whois.domain_info(host, max(args.timeout, 8))
    if module == "ssl":
        from .modules import tlsinfo
        port = getattr(args, "port", None) or parse_target(url).port or 443
        return {"certificate": tlsinfo.certificate(host, port, args.timeout),
                "protocols": tlsinfo.protocols(host, port, args.timeout)}
    if module == "wayback":
        from .modules import passive
        urls = passive.wayback(host, getattr(args, "limit", 1000), max(args.timeout, 20))
        return {"total": len(urls), **passive.classify_urls(urls), "urls": urls}
    if module == "crawl":
        from .modules import crawler
        return crawler.crawl(url, getattr(args, "depth", 2), getattr(args, "max_pages", 40), args.timeout,
                             progress=lambda p: output_log(f"[+] {p.get('status')} {p['url']}"))
    if module == "robots":
        from .modules import robots
        return robots.discover(url, args.timeout)
    if module == "audit":
        from .modules import webaudit
        data = webaudit.audit(url, args.timeout)
        data.pop("headers_raw", None)
        return data
    if module == "tech":
        from .modules import fingerprint
        return fingerprint.fingerprint(url, args.timeout)
    if module == "waf":
        from .modules import webaudit
        return webaudit.waf_detect(url, args.timeout, getattr(args, "probe", False))
    if module in ("forms", "csp", "exposure"):
        from .modules import webchecks
        check = {"forms": webchecks.inspect_forms, "csp": webchecks.inspect_csp,
                 "exposure": webchecks.check_public_endpoints}[module]
        return check(url, args.timeout)
    raise ValueError(f"Unknown module: {module}")


def run(args):
    output_log = (lambda line: print(line, file=sys.stderr, flush=True)) if args.json else log
    if args.threads < 1 or args.threads > 100:
        raise ValueError("--threads must be between 1 and 100")
    if args.timeout <= 0 or args.timeout > 60:
        raise ValueError("--timeout must be between 0 and 60 seconds")
    parsed = parse_target(args.target)
    host = parsed.hostname
    url = args.target if "://" in args.target else "https://" + args.target
    modules = [m.strip() for m in args.modules.split(",")] if args.command == "scan" else [args.command]
    unknown = set(modules) - set(ORIGINAL + ADDED)
    if unknown:
        raise ValueError("Unknown module(s): " + ", ".join(sorted(unknown)))
    result = {}
    for module in modules:
        output_log(f"[*] Running {module} against {host}")
        try:
            result[module] = _run_module(module, args, host, url, output_log)
        except (ValueError, RuntimeError) as exc:
            if args.command != "scan":
                raise
            output_log(f"[!] {module}: {exc}")
            result[module] = {"error": str(exc)}
    data = result if args.command == "scan" else result[modules[0]]
    emit(data, args.json)
    if args.output:
        from .modules import report
        json_path, md_path = report.save(args.command, args.target, data, args.output)
        output_log(f"[*] Report saved: {md_path}  {json_path}")


def main():
    parser = build_parser()
    args = parser.parse_args()
    if args.command is None:
        if sys.stdin.isatty() and sys.stdout.isatty():
            from .ui import launch
            sys.exit(launch())
        parser.print_help()
        sys.exit(0)
    if not getattr(args, "json", False):
        print(BANNER)
        print("Use only on systems you own or have explicit permission to test.\n")
    try:
        run(args)
    except (ValueError, RuntimeError) as exc:
        print(f"[!] {exc}", file=sys.stderr)
        sys.exit(2)
    except KeyboardInterrupt:
        print("\n[!] Cancelled", file=sys.stderr)
        sys.exit(130)


if __name__ == "__main__":
    main()
