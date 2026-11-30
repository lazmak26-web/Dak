"""Command-line interface."""
import argparse
import json
import sys
from urllib.parse import urlparse
from . import __version__
from .core import COMMON_PORTS, DIRS, headers_tech, parse_ports, parse_target, portscan, subenum, dirb

BANNER = r"""  ____                      
 |  _ \ ___  ___ ___  _ __  
 | |_) / _ \/ __/ _ \| '_ \ 
 |  _ <  __/ (_| (_) | | | |
 |_| \_\___|\___\___/|_| |_|  CLI"""

def emit(data, as_json=False):
    if as_json:
        print(json.dumps(data, indent=2, ensure_ascii=False))
        return
    if isinstance(data, list):
        if not data:
            print("No results found.")
        else:
            for item in data:
                print(item if not isinstance(item, dict) else " | ".join(f"{k}: {v}" for k, v in item.items()))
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

def build_parser():
    parser = argparse.ArgumentParser(
        prog="leak3rs",
        description="Dak Recon — for authorized security reconnaissance. "
                    "Run `leak3rs` with no command to open the interactive dashboard.",
    )
    parser.add_argument("--version", action="version", version=f"leak3rs {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    scan = sub.add_parser("scan", help="Run selected recon modules")
    common_options(scan)
    scan.add_argument("--modules", default="ports,subdomains,dirs,headers", help="Comma-separated: ports,subdomains,dirs,headers")
    ports = sub.add_parser("ports", help="Scan common TCP ports")
    common_options(ports)
    ports.add_argument("--ports", help="Custom TCP ports, e.g. 80,443,8080 or 1-1024")
    subs = sub.add_parser("subdomains", help="Check common subdomain names")
    common_options(subs)
    dirs = sub.add_parser("dirs", help="Check a small common path list")
    common_options(dirs)
    headers = sub.add_parser("headers", help="Inspect HTTP headers and identify common technologies")
    common_options(headers)
    return parser

def run(args):
    output_log = (lambda line: print(line, file=sys.stderr, flush=True)) if args.json else log
    if args.threads < 1 or args.threads > 100:
        raise ValueError("--threads must be between 1 and 100")
    if args.timeout <= 0 or args.timeout > 60:
        raise ValueError("--timeout must be between 0 and 60 seconds")
    parsed = parse_target(args.target)
    host = parsed.hostname
    url = args.target if "://" in args.target else "https://" + args.target
    modules = args.modules.split(",") if args.command == "scan" else [args.command]
    aliases = {"subdomains": "subdomains", "dirs": "dirs", "headers": "headers", "ports": "ports"}
    unknown = set(modules) - set(aliases)
    if unknown:
        raise ValueError("Unknown module(s): " + ", ".join(sorted(unknown)))
    result = {}
    for module in modules:
        log(f"[*] Running {module} against {host}")
        if module == "ports":
            chosen = COMMON_PORTS
            if getattr(args, "ports", None):
                try:
                    chosen = parse_ports(args.ports)
                except ValueError:
                    raise ValueError("--ports must be ports like 80,443 or 1-1024 (1-65535)") from None
            result[module] = portscan(host, chosen, args.threads, min(args.timeout, 5), output_log)
        elif module == "subdomains":
            if host.count(".") < 1:
                raise ValueError("Provide a domain such as example.com for subdomain enumeration")
            result[module] = subenum(host, log)
        elif module == "dirs":
            result[module] = dirb(url, DIRS, args.threads, args.timeout, output_log)
        elif module == "headers":
            result[module] = headers_tech(url, args.timeout, output_log)
    emit(result if args.command == "scan" else result[modules[0]], args.json)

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

if __name__ == "__main__":
    main()
