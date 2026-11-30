"""Settings screen: defaults used to pre-fill scan options."""

from .. import theme
from ..prompts import ask, ask_number, choose
from ..settings import _path
from ...modules.report import default_dir
from .base import console, header, indent, result_table


class SettingsScreen:
    key = "14"
    title = "SETTINGS"
    menu_label = "Settings"

    def _table(self, s):
        table = result_table(("#", {"style": "key", "no_wrap": True}),
                             ("SETTING", {"style": "text", "no_wrap": True}),
                             ("VALUE", {"style": "accent", "no_wrap": True}))
        table.add_row("1", "HTTP timeout", f"{s['http_timeout']}s")
        table.add_row("2", "Port connect timeout", f"{s['port_timeout']}s")
        table.add_row("3", "Threads", str(s["threads"]))
        table.add_row("4", "Layout", s["layout"])
        table.add_row("5", "Reports folder", s["reports_dir"] or default_dir())
        table.add_row("6", "Auto-save full recon", "on" if s["auto_save"] else "off")
        table.add_row("7", "Reset to defaults", "")
        table.add_row("0", "Back", "")
        return table

    def run(self, s):
        message = None
        while True:
            header(self.title, "Defaults for scan options. You can still change them per scan.")
            console.print(indent(self._table(s)))
            console.print()
            theme.note(f"Saved to {_path()}")
            if message:
                message()
            console.print()
            choice = choose("Select", ["1", "2", "3", "4", "5", "6", "7", "0"], default="0")
            if choice == "0":
                return
            if choice == "1":
                s["http_timeout"] = ask_number("HTTP timeout (s)", s["http_timeout"], 0.5, 60.0, float)
            elif choice == "2":
                s["port_timeout"] = ask_number("Port connect timeout (s)", s["port_timeout"], 0.1, 10.0, float)
            elif choice == "3":
                s["threads"] = ask_number("Threads", s["threads"], 1, 100, int)
            elif choice == "4":
                def check(v):
                    v = v.lower()
                    if v not in ("auto", "compact", "wide"):
                        raise ValueError("Choose auto, compact or wide.")
                    return v
                s["layout"] = ask("Layout (auto, compact, wide)", default=s["layout"], validate=check)
                theme.set_layout(s["layout"])
            elif choice == "5":
                def check_dir(v):
                    from pathlib import Path
                    path = Path(v).expanduser()
                    if path.exists() and not path.is_dir():
                        raise ValueError("That path is a file, not a folder.")
                    return str(path)
                s["reports_dir"] = ask("Reports folder (Termux shared storage: ~/storage/shared/leak3rs)",
                                       default=s["reports_dir"] or default_dir(), validate=check_dir)
            elif choice == "6":
                s["auto_save"] = not s["auto_save"]
            elif choice == "7":
                s.reset()
                theme.set_layout(s["layout"])
            if s.save():
                message = lambda: theme.ok("Settings saved.")
            else:
                message = lambda: theme.warn("Could not write the settings file; changes apply to this session only.")
