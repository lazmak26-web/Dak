"""HTTP headers and technology detection screens — both use recon.core.headers_tech,
the project's single request that returns headers and detected technologies."""
from rich.text import Text

from ...core import headers_tech, parse_target
from .. import theme
from .base import (Screen, advanced_step, ask_step, console, fmt_duration, indent,
                   kv_panel, report_outcome, result_table, run_single, status_style,
                   to_url, validate_url)


def fetch(url, timeout):
    return run_single(f"Requesting {url}", lambda: headers_tech(url, timeout, log=lambda _l: None))


def _overview(data, elapsed):
    status = Text(str(data["status"]), style=status_style(data["status"]))
    return kv_panel("RESPONSE", [
        ("Status", status),
        ("Final URL", data["url"]),
        ("Headers", str(len(data["headers"]))),
        ("Time", fmt_duration(elapsed)),
    ])


def render_headers(run):
    if run.cancelled:
        console.print()
        theme.warn("Request cancelled.")
        return
    if not report_outcome(run, ""):
        return
    data = run.value
    console.print(_overview(data, run.elapsed))
    table = result_table(("HEADER", {"style": "accent", "no_wrap": theme.tier() != "compact",
                                     "overflow": "fold"}),
                         ("VALUE", {"style": "text", "overflow": "fold"}))
    for key, value in data["headers"].items():
        table.add_row(key, value)
    console.print()
    console.print(indent(table))


def render_tech(run, overview=True):
    if run.cancelled:
        console.print()
        theme.warn("Request cancelled.")
        return
    if not report_outcome(run, ""):
        return
    data = run.value
    if overview:
        console.print(_overview(data, run.elapsed))
        console.print()
    if data["tech"]:
        table = result_table(("TECHNOLOGY", {"style": "strong", "no_wrap": True}),
                             ("STATUS", {"style": "ok", "no_wrap": True}))
        for name in data["tech"]:
            table.add_row(name, "detected")
        console.print(indent(table))
        console.print()
        count = len(data["tech"])
        theme.ok(f"{count} {'technology' if count == 1 else 'technologies'} detected")
    else:
        theme.warn("No known technology signatures matched.")
    lower = {k.lower(): v for k, v in data["headers"].items()}
    for name in ("server", "x-powered-by"):
        if name in lower:
            theme.info(f"{name.title()} header: {lower[name]}")
    theme.note("Detection matches common markers in headers and page body; "
               "treat it as a hint, not proof.")


class _HttpScreen(Screen):
    def steps(self):
        s = self.settings
        return [
            ask_step("target", "Target URL", validate_url),
            advanced_step([("timeout", "Timeout (s)", lambda: s["http_timeout"], 0.5, 60.0, float)]),
        ]

    def summary(self, state):
        return [
            ("URL", parse_target(to_url(state["target"]), require_url=True).geturl()),
            ("Request", "GET, follows redirects"),
            ("Timeout", f"{state['timeout']}s"),
        ]


class HeadersScreen(_HttpScreen):
    key = "4"
    title = "HTTP HEADERS"
    menu_label = "HTTP Headers"
    description = "Fetch a URL and inspect its response headers."

    def execute(self, state):
        render_headers(fetch(to_url(state["target"]), state["timeout"]))


class TechScreen(_HttpScreen):
    key = "5"
    title = "TECHNOLOGY DETECTION"
    menu_label = "Technology Detection"
    description = "Identify common servers, frameworks and CMSs from a response."

    def execute(self, state):
        render_tech(fetch(to_url(state["target"]), state["timeout"]))
