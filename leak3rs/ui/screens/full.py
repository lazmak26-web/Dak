"""Full recon: run the selected modules one after another against one target,
show a summary table and (optionally) save a combined report."""
import time

from rich.text import Text

from ...core import COMMON_PORTS, DIRS, parse_target
from ...modules import webchecks
from . import dirs, http, network, ports, subdomains
from .. import theme
from ..prompts import ask
from .base import (Outcome, Screen, advanced_step, ask_step, console, fmt_duration, indent,
                   is_ip, options_menu, parse_multi, result_table, run_single, save_report,
                   section, to_url, validate_url)

# key, label, detail, needs a domain (not an IP)
MODULES = [
    ("ports", "Port scan", f"{len(COMMON_PORTS)} common ports + banners", False),
    ("dns", "DNS records", "records, SPF/DMARC, AXFR test", True),
    ("whois", "WHOIS & IP", "registration, IP owner, ASN", False),
    ("tls", "SSL/TLS", "certificate and TLS versions", False),
    ("subdomains", "Subdomains", "quick wordlist + crt.sh", True),
    ("dirs", "Directories", f"{len(DIRS)} common paths", False),
    ("headers", "Headers & security", "security headers, cookies, CORS", False),
    ("tech", "Technology", "frameworks, CMS, versions", False),
    ("waf", "WAF / CDN", "protection fingerprint", False),
    ("crawl", "Crawler", "depth 1, up to 20 pages", False),
    ("robots", "Robots & sitemaps", "robots.txt, sitemap, security.txt", False),
    ("wayback", "Wayback URLs", "up to 500 archived URLs", True),
    ("forms", "Form review", "inspect actions and transport; never submit forms", False),
    ("csp", "CSP review", "check Content-Security-Policy directives", False),
    ("exposure", "Public endpoints", "HEAD-only checks for public metadata endpoints", False),
]
LABELS = {key: label for key, label, _, _ in MODULES}


def parse_modules(value):
    return [MODULES[i - 1][0] for i in parse_multi(value, len(MODULES))]


class FullScreen(Screen):
    key = "13"
    title = "FULL RECON"
    menu_label = "Full Recon"
    description = "Run several modules against one target, then review a summary and a saved report."

    def steps(self):
        s = self.settings

        def modules_step(state):
            console.print()
            options_menu([(i, label, detail) for i, (_, label, detail, _) in enumerate(MODULES, 1)])
            raw = ask("Modules (all, or e.g. 1,4,7)", default=state.get("modules_raw", "all"),
                      validate=lambda v: (parse_modules(v), v)[1])
            state["modules_raw"] = raw
            state["modules"] = parse_modules(raw)

        return [
            ask_step("target", "Target hostname or URL", validate_url),
            modules_step,
            advanced_step([
                ("port_timeout", "Port timeout (s)", lambda: s["port_timeout"], 0.1, 10.0, float),
                ("timeout", "HTTP timeout (s)", lambda: s["http_timeout"], 0.5, 60.0, float),
                ("threads", "Threads", lambda: s["threads"], 1, 100, int),
            ]),
        ]

    def summary(self, state):
        return [
            ("Target", state["target"]),
            ("Modules", ", ".join(LABELS[m] for m in state["modules"])),
            ("Timeouts", f"ports {state['port_timeout']}s · http {state['timeout']}s"),
            ("Threads", str(state["threads"])),
            ("Report", "saved automatically" if self.settings["auto_save"] else "offered at the end"),
        ]

    def _run_module(self, key, host, url, state):
        t, th = state["timeout"], state["threads"]
        if key == "ports":
            return ports.run_ports(host, list(COMMON_PORTS), th, state["port_timeout"], True)
        if key == "dns":
            return network.run_dns(host, 4.0, True)
        if key == "whois":
            return network.run_whois(host)
        if key == "tls":
            return network.run_tls(host, check_protocols=True)
        if key == "subdomains":
            return subdomains.run_subdomains(host, [1, 3], max(th, 20))
        if key == "dirs":
            return dirs.run_dirs(url, list(DIRS), min(th, 50), t)
        if key == "headers":
            return http.run_audit(url, t, show_raw=False)
        if key == "tech":
            return http.run_tech(url, t)
        if key == "waf":
            return http.run_waf(url, t, probe=False)
        if key == "crawl":
            return http.run_crawl(url, 1, 20, t)
        if key == "robots":
            return http.run_robots(url, t)
        if key == "forms":
            run = run_single("Inspecting forms (read-only)", lambda: webchecks.inspect_forms(url, t))
            return Outcome.from_run(run, run.value, f"{run.value.get('form_count', 0)} forms" if run.value else "—")
        if key == "csp":
            run = run_single("Reviewing CSP", lambda: webchecks.inspect_csp(url, t))
            return Outcome.from_run(run, run.value, f"{len(run.value.get('issues', []))} observations" if run.value else "—")
        if key == "exposure":
            run = run_single("Checking public endpoints (HEAD only)", lambda: webchecks.check_public_endpoints(url, t))
            return Outcome.from_run(run, run.value, f"{run.value.get('checked', 0)} checked" if run.value else "—")
        return subdomains.run_wayback(host, 500)

    def execute(self, state):
        host = parse_target(state["target"]).hostname
        url = to_url(state["target"])
        needs_domain = {key for key, _, _, need in MODULES if need}
        selected = state["modules"]
        rows, report = [], {"target": state["target"], "host": host, "modules": {}}
        stop = False
        for index, key in enumerate(selected, 1):
            label = LABELS[key]
            if stop:
                rows.append((label, Text("skipped", style="muted"), "—", "—"))
                continue
            if key in needs_domain and (is_ip(host) or host.count(".") < 1):
                rows.append((label, Text("skipped", style="muted"), "needs a domain", "—"))
                continue
            section(f"{index}/{len(selected)}  {label.upper()}")
            start = time.monotonic()
            outcome = self._run_module(key, host, url, state)
            elapsed = time.monotonic() - start
            if outcome.data is not None:
                report["modules"][key] = outcome.data
            style = {"done": "ok", "failed": "err", "cancelled": "warn"}[outcome.status]
            rows.append((label, Text(outcome.status, style=style), outcome.summary or "—", fmt_duration(elapsed)))
            if outcome.status == "cancelled":
                stop = True

        section("SUMMARY")
        compact = theme.tier() == "compact"
        cols = [("MODULE", {"style": "strong", "no_wrap": True}),
                ("STATUS", {"no_wrap": True}),
                ("FINDINGS", {"style": "accent", "overflow": "fold"})]
        if not compact:
            cols.append(("TIME", {"style": "muted", "justify": "right", "no_wrap": True}))
        table = result_table(*cols)
        for row in rows:
            table.add_row(*(row[:3] if compact else row))
        console.print()
        console.print(indent(table))
        console.print()
        done = sum(1 for r in rows if r[1].plain == "done")
        skipped = sum(1 for r in rows if r[1].plain == "skipped")
        ran = len(rows) - skipped
        if stop:
            theme.warn("Scan cancelled — remaining modules were skipped.")
        else:
            theme.ok(f"{done} of {ran} modules completed for {host}"
                     + (f"  ·  {skipped} skipped (they need a domain, not an IP)" if skipped else "") + ".")
        report["summary"] = [{"module": r[0], "status": r[1].plain, "findings": r[2], "time": r[3]} for r in rows]
        status = "cancelled" if stop else "done"
        if self.settings["auto_save"] and report["modules"]:
            save_report(self.settings, "Full Recon", state["target"], report)
            return Outcome(None, status, f"{done} modules")
        return Outcome(report if report["modules"] else None, status, f"{done} modules")
