"""Directory discovery screen — runs recon.core.dirb."""
from urllib.parse import urlparse

from rich.text import Text

from ...core import DIRS, dirb, parse_target
from .. import theme
from .base import (Screen, advanced_step, ask_step, console, fmt_duration, fmt_size,
                   found_line, indent, report_outcome, result_table, run_tracked,
                   status_style, to_url, validate_url)


def _path(url):
    return urlparse(url).path or "/"


def scan(url, threads, timeout):
    return run_tracked(
        "Checking paths", len(DIRS),
        lambda progress: dirb(url, DIRS, threads, timeout, log=lambda _l: None, progress=progress),
        lambda item: found_line(Text.assemble((str(item["code"]), status_style(item["code"])),
                                              ("  ", ""), (_path(item["url"]), "strong")),
                                style=status_style(item["code"])),
    )


def render(run):
    if not report_outcome(run, "paths"):
        return
    found = run.value if run.value is not None else run.items
    if not found:
        theme.warn(f"None of the {len(DIRS)} paths returned an interesting status.")
        return
    compact = theme.tier() == "compact"
    table = result_table(("STATUS", {"no_wrap": True}),
                         ("SIZE", {"style": "muted", "justify": "right", "no_wrap": True}),
                         ("PATH" if compact else "URL", {"style": "strong", "overflow": "fold"}))
    for item in sorted(found, key=lambda i: (i["code"], i["url"])):
        table.add_row(Text(str(item["code"]), style=status_style(item["code"])),
                      fmt_size(item["size"]),
                      _path(item["url"]) if compact else item["url"])
    console.print()
    console.print(indent(table))
    console.print()
    if not run.cancelled:
        theme.ok(f"{len(found)} of {len(DIRS)} paths responded in {fmt_duration(run.elapsed)}")


class DirScreen(Screen):
    key = "3"
    title = "DIRECTORY DISCOVERY"
    menu_label = "Directory Discovery"
    description = "Check common paths and report their HTTP status codes."

    def steps(self):
        s = self.settings
        return [
            ask_step("target", "Target URL", validate_url),
            advanced_step([
                ("timeout", "Timeout (s)", lambda: s["http_timeout"], 0.5, 60.0, float),
                ("threads", "Threads", lambda: min(s["threads"], 50), 1, 50, int),
            ]),
        ]

    def summary(self, state):
        return [
            ("URL", parse_target(to_url(state["target"]), require_url=True).geturl()),
            ("Wordlist", f"{len(DIRS)} common paths"),
            ("Timeout", f"{state['timeout']}s per request"),
            ("Threads", str(state["threads"])),
        ]

    def execute(self, state):
        render(scan(to_url(state["target"]), state["threads"], state["timeout"]))
