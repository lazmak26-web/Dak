"""Port scanner screen — runs recon.core.portscan."""
import socket

from rich.text import Text

from ...core import parse_ports, parse_target, portscan, resolve_host
from .. import theme
from .base import (Screen, advanced_step, ask_step, console, fmt_duration, found_line,
                   indent, report_outcome, result_table, run_tracked, validate_host)


def _service(port):
    try:
        return socket.getservbyport(port, "tcp")
    except (OSError, OverflowError):
        return ""


def describe_ports(spec, ports):
    if not spec or spec.strip().lower() in ("top", "common", "default"):
        return f"{len(ports)} common ports"
    return f"{spec}  ({len(ports)} ports)"


def scan(host, ports, threads, timeout):
    return run_tracked(
        "Scanning ports", len(ports),
        lambda progress: portscan(host, ports, threads, timeout, log=lambda _l: None, progress=progress),
        lambda port: found_line(Text.assemble((f"{port}/tcp", "strong"), ("  open", "ok"))),
    )


def render(run, scanned):
    if not report_outcome(run, "open ports"):
        return
    open_ports = sorted(run.value if run.value is not None else run.items)
    if not open_ports:
        theme.warn(f"No open ports found among {scanned} scanned.")
        return
    table = result_table(("PORT", {"style": "strong", "justify": "right", "no_wrap": True}),
                         ("STATE", {"style": "ok", "no_wrap": True}),
                         ("SERVICE", {"style": "muted", "overflow": "ellipsis"}))
    for port in open_ports:
        table.add_row(f"{port}/tcp", "open", _service(port) or "—")
    console.print()
    console.print(indent(table))
    console.print()
    if not run.cancelled:
        theme.ok(f"{len(open_ports)} open of {scanned} scanned in {fmt_duration(run.elapsed)}")
    theme.note("Service names are the standard port assignments, not fingerprints.")


class PortScreen(Screen):
    key = "1"
    title = "PORT SCANNER"
    menu_label = "Port Scanner"
    description = "TCP connect scan of a host you are authorized to test."

    def steps(self):
        s = self.settings
        def ports_step(state):
            from ..prompts import ask
            spec = ask("Ports (top, 80,443 or 1-1024)", default=state.get("ports_spec", "top"),
                       validate=lambda v: (parse_ports(v), v)[1])
            state["ports_spec"] = spec
            state["ports"] = parse_ports(spec)
        return [
            ask_step("target", "Target IP or hostname", validate_host),
            ports_step,
            advanced_step([
                ("timeout", "Timeout (s)", lambda: s["port_timeout"], 0.1, 10.0, float),
                ("threads", "Threads", lambda: s["threads"], 1, 100, int),
            ]),
        ]

    def summary(self, state):
        return [
            ("Target", parse_target(state["target"]).hostname),
            ("Ports", describe_ports(state["ports_spec"], state["ports"])),
            ("Timeout", f"{state['timeout']}s per connection"),
            ("Threads", str(state["threads"])),
        ]

    def execute(self, state):
        host = parse_target(state["target"]).hostname
        try:
            address = resolve_host(host)
        except RuntimeError as exc:
            from ..errors import show_failure
            show_failure("Scan failed", exc)
            return
        if address != host:
            theme.info(f"{host} resolves to {address}")
        render(scan(host, state["ports"], state["threads"], state["timeout"]), len(state["ports"]))

