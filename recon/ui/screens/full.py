"""Full recon screen — runs the selected existing modules one after another,
the same modules as `recon scan` (ports, subdomains, dirs, headers)."""
from rich.text import Text

from ...core import COMMON_PORTS, parse_target
from .. import theme
from . import dirs, http, ports, subdomains
from .base import (Screen, advanced_step, ask_step, console, fmt_duration, indent, is_ip,
                   result_table, section, to_url, validate_url)
from ..prompts import ask

MODULES = [
    ("ports", "Port scan", f"{len(COMMON_PORTS)} common TCP ports"),
    ("subdomains", "Subdomains", "common names via DNS"),
    ("dirs", "Directories", "common paths over HTTP"),
    ("headers", "Headers & tech", "response headers and technology hints"),
]
LABELS = {key: label for key, label, _ in MODULES}


def parse_modules(value):
    v = value.strip().lower()
    if v in ("all", "a", "*"):
        return [key for key, _, _ in MODULES]
    chosen = []
    for part in v.replace(" ", ",").split(","):
        if not part:
            continue
        if not part.isdigit() or not 1 <= int(part) <= len(MODULES):
            raise ValueError(f"Choose numbers 1-{len(MODULES)}, e.g. 1,3 — or 'all'.")
        key = MODULES[int(part) - 1][0]
        if key not in chosen:
            chosen.append(key)
    if not chosen:
        raise ValueError("Select at least one module.")
    return [key for key, _, _ in MODULES if key in chosen]


def _count(key, run):
    if run.value is None:
        return str(len(run.items)) if run.items else "—"
    if key == "headers":
        return f"{len(run.value['headers'])} headers · {len(run.value['tech'])} tech"
    return str(len(run.value))


class FullScreen(Screen):
    key = "6"
    title = "FULL RECON SCAN"
    menu_label = "Full Recon Scan"
    description = "Run several modules against one target, then review a summary."

    def steps(self):
        s = self.settings

        def target_step(state):
            ask_step("target", "Target hostname or URL", validate_url)(state)

        def modules_step(state):
            console.print()
            for i, (key, label, detail) in enumerate(MODULES, 1):
                line = Text("    ")
                line.append(f"{i}", style="key")
                line.append(f"  {label:<16}", style="text")
                line.append(detail, style="muted")
                console.print(line, overflow="ellipsis", no_wrap=True)
            host = parse_target(state["target"]).hostname

            def check(value):
                chosen = parse_modules(value)
                if "subdomains" in chosen and (host.count(".") < 1 or is_ip(host)):
                    raise ValueError(f"Subdomains need a domain such as example.com, not '{host}'.")
                return chosen
            default = state.get("modules_raw", "all")
            raw = ask("Modules (all, or e.g. 1,3)", default=default,
                      validate=lambda v: (check(v), v)[1])
            state["modules_raw"] = raw
            state["modules"] = parse_modules(raw)

        return [
            target_step,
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
        ]

    def execute(self, state):
        host = parse_target(state["target"]).hostname
        url = to_url(state["target"])
        selected = state["modules"]
        rows = []
        stop = False
        for index, key in enumerate(selected, 1):
            label = LABELS[key]
            if stop:
                rows.append((label, Text("skipped", style="muted"), "—", "—"))
                continue
            section(f"{index}/{len(selected)}  {label.upper()}")
            if key == "ports":
                run = ports.scan(host, list(COMMON_PORTS), state["threads"], state["port_timeout"])
                ports.render(run, len(COMMON_PORTS))
            elif key == "subdomains":
                run = subdomains.scan(host)
                subdomains.render(run)
            elif key == "dirs":
                run = dirs.scan(url, min(state["threads"], 50), state["timeout"])
                dirs.render(run)
            else:
                run = http.fetch(url, state["timeout"])
                http.render_headers(run)
                if run.value is not None:
                    console.print()
                    http.render_tech(run, overview=False)
            if run.error is not None:
                status = Text("failed", style="err")
            elif run.cancelled:
                status = Text("cancelled", style="warn")
                stop = True
            else:
                status = Text("done", style="ok")
            rows.append((label, status, _count(key, run), fmt_duration(run.elapsed)))

        section("SUMMARY")
        table = result_table(("MODULE", {"style": "strong", "no_wrap": True}),
                             ("STATUS", {"no_wrap": True}),
                             ("FINDINGS", {"style": "accent", "overflow": "fold"}),
                             ("TIME", {"style": "muted", "justify": "right", "no_wrap": True}))
        for row in rows:
            table.add_row(*row)
        console.print()
        console.print(indent(table))
        console.print()
        if stop:
            theme.warn("Scan cancelled — remaining modules were skipped.")
        else:
            failed = sum(1 for r in rows if r[1].plain == "failed")
            if failed:
                theme.warn(f"{len(rows) - failed} of {len(rows)} modules completed, {failed} failed.")
            else:
                theme.ok(f"{len(rows)} of {len(rows)} {'module' if len(rows) == 1 else 'modules'}"
                         f" completed for {host}.")
