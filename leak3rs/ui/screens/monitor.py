"""Local system monitor adapted from the non-attack monitoring concept in MHDDoS.

Only local telemetry is exposed here. No traffic-generation or remote stress
endpoints are imported or executed.
"""
from rich.text import Text

from .. import theme
from .base import console, header, indent, kv_panel


class SystemMonitorScreen:
    key = "16"
    title = "SYSTEM & NETWORK MONITOR"
    menu_label = "System Monitor"
    description = "Local CPU, memory and network-interface counters."

    def run(self, settings):
        header(self.title, "MHDDoS-inspired local telemetry · read-only · no network traffic generated")
        try:
            import psutil
        except ImportError:
            theme.warn("System metrics require psutil. Install dependencies with: pip install -r requirements.txt")
            return

        try:
            cpu = psutil.cpu_percent(interval=0.5)
            memory = psutil.virtual_memory()
            net = psutil.net_io_counters()
            rows = [
                ("CPU usage", f"{cpu:.1f}%"),
                ("Memory usage", f"{memory.percent:.1f}% ({_bytes(memory.used)} / {_bytes(memory.total)})"),
                ("Network sent", _bytes(net.bytes_sent)),
                ("Network received", _bytes(net.bytes_recv)),
                ("Packets sent", f"{net.packets_sent:,}"),
                ("Packets received", f"{net.packets_recv:,}"),
                ("Active processes", f"{len(psutil.pids()):,}"),
            ]
            console.print(indent(kv_panel("LOCAL SYSTEM STATUS", rows)))
            console.print()
            theme.ok("Read-only system snapshot complete.")
            theme.note("Network counters are cumulative since system boot; they are not target traffic measurements.")
        except (OSError, psutil.Error) as exc:
            theme.error(f"Could not read system metrics: {exc}")


def _bytes(value):
    value = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.1f} {unit}"
        value /= 1024
