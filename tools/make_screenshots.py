"""Render README screenshots from the real interface components.

Starts nothing itself: point it at a host you control, for example a local
`python -m http.server 8765`, and it runs the real scanners against it.

    python tools/make_screenshots.py http://127.0.0.1:8765
"""
import io
import sys
from pathlib import Path

from rich.console import Console

import recon.ui.theme as theme

OUT = Path(__file__).resolve().parent.parent / "docs" / "screenshots"


def recording_console(width):
    # Not a terminal: live progress renders only its final frame, as on screen
    # after a scan completes. Colors are kept by naming the color system.
    return Console(theme=theme.THEME, highlight=False, record=True, width=width,
                   color_system="truecolor", file=io.StringIO())


def shoot(name, width, draw):
    theme.console = recording_console(width)
    # Modules keep a reference to the console; point them at the recorder.
    from recon.ui import app
    from recon.ui.screens import base, dirs, full, http, ports, subdomains
    for module in (app, base, dirs, full, http, ports, subdomains):
        module.console = theme.console
    theme.console.clear = lambda *a, **k: None
    draw()
    OUT.mkdir(parents=True, exist_ok=True)
    theme.console.save_svg(str(OUT / f"{name}.svg"), title="leak3rs")
    print("wrote", OUT / f"{name}.svg")


def main(url):
    from urllib.parse import urlparse

    from recon.ui import app
    from recon.ui.screens import base, full, ports

    host = urlparse(url).hostname
    port = urlparse(url).port

    shoot("dashboard", 92, app.dashboard)
    shoot("dashboard-termux", 42, app.dashboard)

    def port_screen():
        screen = ports.PortScreen()
        screen.settings = app.settings
        state = {"target": host, "ports_spec": f"{port},8000-8100,1-1024",
                 "timeout": 0.5, "threads": 60}
        state["ports"] = ports.parse_ports(state["ports_spec"])
        base.header(screen.title, screen.description)
        theme.console.print(base.kv_panel("READY", screen.summary(state)))
        base.section("SCAN")
        screen.execute(state)
    shoot("port-scanner", 92, port_screen)

    def full_screen():
        screen = full.FullScreen()
        screen.settings = app.settings
        state = {"target": url, "modules": ["ports", "dirs", "headers"],
                 "port_timeout": 0.5, "timeout": 4.0, "threads": 30}
        base.header(screen.title, screen.description)
        theme.console.print(base.kv_panel("READY", screen.summary(state)))
        base.section("SCAN")
        screen.execute(state)
    shoot("full-recon", 92, full_screen)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8765")
