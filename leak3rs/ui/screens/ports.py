"""Port scanner screen — leak3rs.core.portscan, then optional banner grabbing."""
import concurrent.futures as cf
import socket

from rich.text import Text

from ...core import parse_ports, parse_target, portscan, resolve_host
from ...modules.services import grab_banner
from .. import theme
from ..prompts import ask
from .base import (Outcome, Screen, advanced_step, ask_step, console, fmt_duration,
                   found_line, indent, report_outcome, result_table, run_tracked,
                   validate_host, yes_no_step)

PRESETS = {"top": "32 common ports", "top100": "100 common ports",
           "web": "25 web ports", "all": "all 65535 ports"}


def _service(port):
    try:
        return socket.getservbyport(port, "tcp")
    except (OSError, OverflowError):
        return ""


def describe_ports(spec, ports):
    key = (spec or "top").strip().lower()
    if key in ("", "common", "default"):
        key = "top"
    if key in PRESETS:
        return PRESETS[key]
    return f"{spec}  ({len(ports)} ports)"


def scan(host, ports, threads, timeout):
    return run_tracked(
        "Scanning ports", len(ports),
        lambda progress: portscan(host, ports, threads, timeout, log=lambda _l: None, progress=progress),
        lambda port: found_line(Text.assemble((f"{port}/tcp", "strong"), ("  open", "ok"))),
    )


def banners(host, open_ports, timeout):
    """Grab banners for open ports in parallel (real connections, progress per port)."""
    def work(progress):
        result = {}
        pool = cf.ThreadPoolExecutor(max_workers=min(20, max(1, len(open_ports))))
        futures = {pool.submit(grab_banner, host, p, timeout): p for p in open_ports}
        try:
            for future in cf.as_completed(futures):
                result[futures[future]] = future.result()
                progress(None)
        except BaseException:
            pool.shutdown(wait=False, cancel_futures=True)
            raise
        pool.shutdown(wait=False)
        return result
    return run_tracked("Reading banners", len(open_ports), work, lambda _i: None)


def render(run, scanned, banner_map=None):
    if not report_outcome(run, "open ports"):
        return []
    open_ports = sorted(run.value if run.value is not None else run.items)
    if not open_ports:
        theme.warn(f"No open ports found among {scanned} scanned.")
        return []
    compact = theme.tier() == "compact"
    cols = [("PORT", {"style": "strong", "justify": "right", "no_wrap": True}),
            ("STATE", {"style": "ok", "no_wrap": True}),
            ("SERVICE", {"style": "muted", "no_wrap": True, "overflow": "ellipsis"})]
    if banner_map is not None:
        cols.append(("BANNER", {"style": "accent", "overflow": "fold"}))
    table = result_table(*cols)
    rows = []
    for port in open_ports:
        banner = (banner_map or {}).get(port, "")
        row = [f"{port}/tcp", "open", _service(port) or "—"]
        if banner_map is not None:
            row.append(banner or "—")
        table.add_row(*row)
        rows.append({"port": port, "state": "open", "service": _service(port), "banner": banner})
    console.print()
    console.print(indent(table))
    console.print()
    if not run.cancelled:
        theme.ok(f"{len(open_ports)} open of {scanned} scanned in {fmt_duration(run.elapsed)}")
    if not compact:
        theme.note("SERVICE is the standard port assignment; BANNER is what the service actually said.")
    return rows


def run_ports(host, ports, threads, timeout, with_banners):
    run = scan(host, ports, threads, timeout)
    banner_map = None
    open_ports = sorted(run.value if run.value is not None else run.items)
    if with_banners and open_ports and run.error is None and not run.cancelled:
        brun = banners(host, open_ports, max(timeout, 2.0))
        banner_map = brun.value if brun.value is not None else {}
    rows = render(run, len(ports), banner_map)
    data = {"host": host, "scanned": len(ports), "open": rows}
    return Outcome.from_run(run, data, summary=f"{len(rows)} open")


class PortScreen(Screen):
    key = "1"
    title = "PORT SCANNER"
    menu_label = "Port Scanner"
    description = "TCP connect scan with service banners, on a host you are authorized to test."

    def steps(self):
        s = self.settings

        def ports_step(state):
            spec = ask("Ports (top, top100, web, all, 80,443, 1-1024)",
                       default=state.get("ports_spec", "top"),
                       validate=lambda v: (parse_ports(v), v)[1])
            state["ports_spec"] = spec
            state["ports"] = parse_ports(spec)
        return [
            ask_step("target", "Target IP or hostname", validate_host),
            ports_step,
            yes_no_step("banners", "Grab service banners?", default=True),
            advanced_step([
                ("timeout", "Timeout (s)", lambda: s["port_timeout"], 0.1, 10.0, float),
                ("threads", "Threads", lambda: max(s["threads"], 30), 1, 100, int),
            ]),
        ]

    def summary(self, state):
        return [
            ("Target", parse_target(state["target"]).hostname),
            ("Ports", describe_ports(state["ports_spec"], state["ports"])),
            ("Banners", "yes" if state["banners"] else "no"),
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
            return Outcome(None, "failed", "—")
        if address != host:
            theme.info(f"{host} resolves to {address}")
        return run_ports(host, state["ports"], state["threads"], state["timeout"], state["banners"])
