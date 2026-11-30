"""Interactive dashboard: splash, main menu and navigation loop."""
import time

from rich.align import Align
from rich.console import Group
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from . import theme
from .errors import Back, ExitApp, ToMenu
from .logo import lockup, mark, wordmark
from .prompts import choose
from .settings import settings

console = theme.console


def splash():
    """Loading screen: shown while settings and screen modules load."""
    console.clear()
    console.print()
    console.print(Align.center(mark("full" if console.height >= 16 else "mini")))
    console.print()
    if theme.tier() != "compact":
        console.print(Align.center(wordmark()))
        console.print()
    start = time.monotonic()
    with console.status(Text("Loading modules", style="muted"), spinner=theme.spinner(), spinner_style="brand"):
        settings.load()
        theme.set_layout(settings["layout"])
        from . import screens  # noqa: F401  (imports every screen module)
        # Keep the brand visible briefly on fast machines; this waits, it does not fake work.
        remaining = 0.6 - (time.monotonic() - start)
        if remaining > 0:
            time.sleep(remaining)


def _menu_row(key, label, description, layout):
    row = [Text(f"[{int(key):02d}]", style="key"), Text(label, style="text")]
    if layout == "wide":
        row.append(Text(description, style="muted"))
    return row


def _menu_grid(items, layout, label_width):
    grid = Table.grid(padding=(0, 2))
    grid.add_column(no_wrap=True)
    grid.add_column(no_wrap=True, overflow="ellipsis", min_width=label_width)
    if layout == "wide":
        grid.add_column(no_wrap=True, overflow="ellipsis")
    for key, label, description in items:
        grid.add_row(*_menu_row(key, label, description, layout))
    return grid


def _label(text):
    return Text(" ".join(text), style="faint")


def _status_bar(layout):
    bar = Table.grid(expand=True)
    bar.add_column(no_wrap=True, overflow="ellipsis")
    if layout == "wide":
        bar.add_column(justify="right", no_wrap=True)
    left = Text()
    left.append(theme.glyph("ok") + " ", style="ok")
    left.append("ready", style="text")
    if layout == "compact":
        left.append(f"  {settings['http_timeout']}s · {settings['threads']} threads", style="muted")
    else:
        left.append(f"   http {settings['http_timeout']}s · ports {settings['port_timeout']}s"
                    f" · {settings['threads']} threads", style="muted")
    if layout == "wide":
        bar.add_row(left, Text("authorized use only", style="faint"))
    else:
        bar.add_row(left)
    return bar


def dashboard(notice=None):
    from .screens import DESCRIPTIONS, SECTIONS

    layout = theme.tier()
    console.clear()
    groups = [(name, [(sc.key, sc.menu_label, DESCRIPTIONS[sc.key]) for sc in group])
              for name, group in SECTIONS]
    groups[-1][1].append(("0", "Exit", "Close the session"))
    label_width = max(len(label) for _, items in groups for _, label, _ in items)
    # Menu rows + section labels + chrome; shrink the logo when the screen is short.
    menu_height = sum(len(items) + 2 for _, items in groups) + 6
    small = console.height < menu_height + 12

    parts = [Text(""), lockup(layout, small=small), Text(""), Rule(style="faint")]
    tight = console.height < menu_height + 4
    for i, (name, items) in enumerate(groups):
        if i and not tight:
            parts.append(Text(""))
        parts.append(_label(name))
        parts.append(_menu_grid(items, layout, label_width))
    parts += [Rule(style="faint"), _status_bar(layout)]
    width = theme.content_width(84)
    panel = Panel(Group(*parts), box=theme.PANEL_BOX, border_style="border.brand",
                  padding=(0, 2 if layout != "compact" else 1), width=width)
    console.print(Align.center(panel) if console.width > width else panel)
    if notice:
        notice()
    console.print()


def goodbye():
    console.print()
    line = Text("  ")
    line.append(theme.glyph("mark") + " ", style="brand")
    line.append("Session closed.", style="muted")
    console.print(line)


def run():
    """Entry point for the interactive interface. Returns a process exit code."""
    from .screens import ALL

    screens = {s.key: s for s in ALL}
    keys = [s.key for s in ALL] + ["0"]
    try:
        splash()
        notice = None
        while True:
            dashboard(notice)
            notice = None
            try:
                choice = choose("Select an option", keys)
            except (Back, ToMenu):
                continue
            if choice == "0":
                break
            try:
                screens[choice].run(settings)
            except (Back, ToMenu):
                continue
            except KeyboardInterrupt:
                notice = lambda: theme.warn("Operation cancelled.")
    except (KeyboardInterrupt, ExitApp):
        pass
    goodbye()
    return 0
