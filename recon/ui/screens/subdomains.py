"""Subdomain enumeration screen — runs recon.core.subenum."""
from rich.text import Text

from ...core import SUBS, TIMEOUT, parse_target, subenum
from .. import theme
from .base import (Screen, ask_step, console, fmt_duration, found_line, indent,
                   report_outcome, result_table, run_tracked, validate_domain)


def scan(domain):
    return run_tracked(
        "Resolving names", len(SUBS),
        lambda progress: subenum(domain, log=lambda _l: None, progress=progress),
        lambda item: found_line(Text.assemble((item["sub"], "strong"), ("  →  ", "faint"),
                                              (", ".join(item["ips"]), "accent"))),
    )


def render(run):
    if not report_outcome(run, "subdomains"):
        return
    found = run.value if run.value is not None else run.items
    if not found:
        theme.warn(f"None of the {len(SUBS)} common names resolved.")
        return
    table = result_table(("SUBDOMAIN", {"style": "strong", "overflow": "fold"}),
                         ("ADDRESSES", {"style": "accent", "overflow": "fold"}))
    for item in found:
        table.add_row(item["sub"], "\n".join(item["ips"]))
    console.print()
    console.print(indent(table))
    console.print()
    if not run.cancelled:
        theme.ok(f"{len(found)} of {len(SUBS)} names resolved in {fmt_duration(run.elapsed)}")


class SubdomainScreen(Screen):
    key = "2"
    title = "SUBDOMAIN ENUMERATION"
    menu_label = "Subdomain Enumeration"
    description = "Resolve common subdomain names with DNS A lookups."

    def steps(self):
        return [ask_step("target", "Domain (e.g. example.com)", validate_domain)]

    def summary(self, state):
        return [
            ("Domain", parse_target(state["target"]).hostname),
            ("Wordlist", f"{len(SUBS)} common names"),
            ("Lookup", f"DNS A records, {TIMEOUT}s limit each"),
        ]

    def execute(self, state):
        render(scan(parse_target(state["target"]).hostname))
