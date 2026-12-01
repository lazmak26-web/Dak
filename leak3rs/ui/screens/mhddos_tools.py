"""MHDDoS utility-style tools integrated into the LEAK3RS dashboard.

This screen exposes bounded, single-request diagnostics only: DNS lookup,
HTTP status/headers, one TCP reachability check, and local network counters.
Traffic-flooding, amplification, proxy rotation, and bypass methods are not
included or invoked.
"""
import socket
import time
from urllib.parse import urlsplit

import requests
from rich.table import Table
from rich.text import Text

from .. import theme
from ..prompts import choose, ask
from .base import console, header, indent, kv_panel, validate_host, validate_url


class MHDDoSToolsScreen:
    key = "17"
    title = "MHDDoS UTILITY TOOLS"
    menu_label = "MHDDoS Utilities"
    description = "DNS, HTTP check, headers, TCP reachability and local stats."

    def run(self, settings):
        while True:
            header(self.title, "Integrated utility diagnostics · one bounded check per run")
            table = Table.grid(padding=(0, 2))
            table.add_column(style="key", no_wrap=True)
            table.add_column(style="text")
            table.add_row("1", "Website status + response time")
            table.add_row("2", "HTTP response headers")
            table.add_row("3", "DNS address lookup")
            table.add_row("4", "Single TCP reachability check")
            table.add_row("5", "Local network statistics")
            table.add_row("0", "Back to LEAK3RS dashboard")
            console.print(indent(kv_panel("INTEGRATED UTILITIES", [("Available", "5 diagnostic tools"), ("Mode", "Single-request / read-only")])) )
            console.print(indent(table))
            choice = choose("Select a utility", ["0", "1", "2", "3", "4", "5"])
            if choice == "0":
                return
            try:
                if choice in ("1", "2"):
                    self._http(settings, headers_only=(choice == "2"))
                elif choice == "3":
                    self._dns(settings)
                elif choice == "4":
                    self._tcp()
                elif choice == "5":
                    self._stats()
            except (OSError, requests.RequestException, RuntimeError, ValueError) as exc:
                theme.error(f"Diagnostic failed: {str(exc)[:180]}")
            console.print()
            theme.note("Each action performs one bounded diagnostic request; no traffic generation is available here.")
            ask("Press Enter to return to utilities", required=False)

    def _http(self, settings, headers_only=False):
        target = ask("Website URL", validate=validate_url)
        url = target if "://" in target else "https://" + target
        start = time.perf_counter()
        response = requests.request(
            "HEAD" if headers_only else "GET", url, timeout=min(float(settings["http_timeout"]), 10),
            allow_redirects=True, stream=True,
            headers={"User-Agent": "LEAK3RS/1.0 (authorized diagnostic)"},
        )
        elapsed = (time.perf_counter() - start) * 1000
        rows = [("URL", response.url), ("HTTP status", f"{response.status_code} {response.reason}"),
                ("Response time", f"{elapsed:.1f} ms"), ("Server", response.headers.get("Server", "not disclosed")),
                ("Content-Type", response.headers.get("Content-Type", "not disclosed"))]
        response.close()
        console.print(indent(kv_panel("HTTP CHECK", rows)))
        theme.ok("Single HTTP diagnostic completed.")

    def _dns(self, settings):
        host = ask("Hostname / domain", validate=validate_host)
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        addresses = sorted({item[4][0] for item in infos})
        console.print(indent(kv_panel("DNS LOOKUP", [("Hostname", host), ("Resolved addresses", "\n".join(addresses[:20]))])))
        theme.ok(f"Resolved {len(addresses)} address(es).")

    def _tcp(self):
        host = ask("Host to check", validate=validate_host)
        raw_port = ask("TCP port", default="443")
        try:
            port = int(raw_port)
            if not 1 <= port <= 65535:
                raise ValueError
        except ValueError:
            raise ValueError("Port must be between 1 and 65535.") from None
        start = time.perf_counter()
        with socket.create_connection((host, port), timeout=3.0):
            elapsed = (time.perf_counter() - start) * 1000
        console.print(indent(kv_panel("TCP REACHABILITY", [("Endpoint", f"{host}:{port}"), ("Result", "Reachable"), ("Connect time", f"{elapsed:.1f} ms")])))
        theme.ok("One TCP connection check completed.")

    def _stats(self):
        import psutil
        net = psutil.net_io_counters()
        rows = [("Bytes sent", _bytes(net.bytes_sent)), ("Bytes received", _bytes(net.bytes_recv)),
                ("Packets sent", f"{net.packets_sent:,}"), ("Packets received", f"{net.packets_recv:,}"),
                ("Active processes", f"{len(psutil.pids()):,}")]
        console.print(indent(kv_panel("LOCAL NETWORK STATISTICS", rows)))
        theme.ok("Local counters read successfully.")


def _bytes(value):
    value = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.1f} {unit}"
        value /= 1024
