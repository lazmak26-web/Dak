"""Building blocks shared by every function screen: header, questions,
confirmation, live progress, result tables and the after-scan menu."""
import time

from rich.panel import Panel
from rich.progress import (BarColumn, MofNCompleteColumn, Progress, SpinnerColumn,
                           TextColumn, TimeElapsedColumn)
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from ... import __version__
from ...core import parse_target
from .. import theme
from ..errors import Back, ExitApp, show_failure
from ..logo import inline_brand
from ..prompts import ask, choose, confirm, nav_hint, run_steps

console = theme.console


# ── targets ──────────────────────────────────────────────────────────────────
# Same rules as the direct CLI: hosts come from parse_target, URLs default to https.

def to_url(target):
    return target if "://" in target else "https://" + target


def validate_host(value):
    return parse_target(value).hostname and value


def validate_url(value):
    parse_target(to_url(value), require_url=True)
    return value


def is_ip(host):
    import ipaddress
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def validate_domain(value):
    host = parse_target(value).hostname
    if host.count(".") < 1 or is_ip(host):
        raise ValueError("Enter a domain such as example.com (not an IP address).")
    return value


# ── chrome ───────────────────────────────────────────────────────────────────

def header(title, subtitle):
    console.clear()
    bar = Table.grid(expand=True)
    bar.add_column(no_wrap=True)
    bar.add_column(justify="right", no_wrap=True)
    left = inline_brand()
    left.append(f"  {theme.glyph('info')}  ", style="faint")
    left.append(title, style="accent.bold")
    right = Text(f"v{__version__}", style="muted") if theme.tier() != "compact" else Text("")
    bar.add_row(left, right)
    console.print(bar)
    console.print(Rule(style="faint"))
    from rich.padding import Padding
    console.print(Padding(Text(subtitle, style="muted"), (0, 0, 0, 2)))
    nav_hint()
    console.print()


def section(text):
    console.print()
    console.print(Rule(Text(f" {text} ", style="muted"), align="left", style="faint"))


def kv_panel(title, rows, border="border.brand"):
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="muted", no_wrap=True)
    grid.add_column(style="text", overflow="fold")
    for key, value in rows:
        grid.add_row(key, value if isinstance(value, Text) else Text(str(value)))
    return Panel(grid, title=Text(f" {title} ", style="brand"), title_align="left",
                 border_style=border, box=theme.PANEL_BOX, padding=(0, 2),
                 width=theme.content_width(72))


def result_table(*columns):
    """columns: (name, options dict) pairs."""
    table = Table(box=theme.TABLE_BOX, border_style="faint", header_style="muted",
                  show_edge=False, pad_edge=False, padding=(0, 2))
    for name, opts in columns:
        table.add_column(name, **opts)
    return table


def indent(renderable):
    from rich.padding import Padding
    return Padding(renderable, (0, 0, 0, 2))


def status_style(code):
    if 200 <= code < 300:
        return "ok"
    if 300 <= code < 400:
        return "accent"
    if code in (401, 403):
        return "warn"
    return "err"


def fmt_size(size):
    if size < 1024:
        return f"{size} B"
    return f"{size / 1024:.1f} KB"


def fmt_duration(seconds):
    return f"{seconds:.1f}s" if seconds < 60 else f"{int(seconds // 60)}m {int(seconds % 60)}s"


# ── running ──────────────────────────────────────────────────────────────────

class RunResult:
    def __init__(self):
        self.value = None
        self.items = []        # findings reported while running (kept on cancel)
        self.cancelled = False
        self.error = None
        self.elapsed = 0.0


def run_tracked(label, total, work, describe_item):
    """Run ``work(progress_callback)`` with a live progress bar.

    The bar advances once per item the scanner reports as finished, so it shows
    real work done. Findings are printed above the bar as they arrive.
    Ctrl+C cancels the scan and keeps what was found so far.
    """
    result = RunResult()
    columns = [SpinnerColumn(theme.spinner(), style="brand"), TextColumn("[text]{task.description}")]
    if theme.tier() != "compact":
        columns.append(BarColumn(bar_width=max(10, min(32, console.width - 52))))
    columns += [MofNCompleteColumn(), TimeElapsedColumn()]
    start = time.monotonic()
    with Progress(*columns, console=console, transient=False) as progress:
        task = progress.add_task(label, total=total)

        def on_item(item):
            if item:
                result.items.append(item)
                progress.console.print(describe_item(item))
            progress.advance(task)

        try:
            result.value = work(on_item)
        except KeyboardInterrupt:
            result.cancelled = True
            progress.update(task, description=f"{label} [warn](cancelled)[/]")
        except (ValueError, RuntimeError) as exc:
            result.error = exc
            progress.update(task, description=f"{label} [err](failed)[/]")
    result.elapsed = time.monotonic() - start
    return result


def run_single(label, work):
    """Run a single request (no measurable steps) behind a spinner."""
    result = RunResult()
    start = time.monotonic()
    try:
        with console.status(Text(label, style="text"), spinner=theme.spinner(), spinner_style="brand"):
            result.value = work()
    except KeyboardInterrupt:
        result.cancelled = True
    except (ValueError, RuntimeError) as exc:
        result.error = exc
    result.elapsed = time.monotonic() - start
    return result


def found_line(text, style="ok"):
    return theme.hanging(theme.glyph("ok"), style,
                         text if isinstance(text, Text) else Text(text, style="text"))


def report_outcome(run, what):
    """Print the closing status line for a finished, cancelled or failed run."""
    console.print()
    if run.error is not None:
        show_failure("Scan failed", run.error)
        return False
    if run.cancelled:
        theme.warn(f"Scan cancelled after {fmt_duration(run.elapsed)} — "
                   f"showing {len(run.items)} {what} found before cancelling.")
        return True
    return True


# ── screen ───────────────────────────────────────────────────────────────────

def after_scan():
    console.print()
    row = Text("  " if theme.tier() != "compact" else " ")
    gap = "   " if theme.tier() == "compact" else "    "
    options = (("1", "Run again"), ("2", "Main menu"), ("0", "Exit"))
    if theme.tier() == "compact":
        for key, label in options:
            console.print(Text.assemble(("  "), (f"[{key}]", "key"), (f" {label}", "text")))
    else:
        for key, label in options:
            row.append(f"[{key}]", style="key")
            row.append(f" {label}{gap}", style="text")
        row.rstrip()
        console.print(row)
    choice = choose("Select", ["1", "2", "0"], default="2")
    if choice == "0":
        raise ExitApp()
    return "again" if choice == "1" else "menu"


class Screen:
    key = ""
    title = ""
    menu_label = ""
    description = ""

    def steps(self):
        return []

    def summary(self, state):
        return []

    def execute(self, state):
        raise NotImplementedError

    def _confirm(self, state):
        console.print()
        console.print(kv_panel("READY", self.summary(state)))
        if not confirm("Start scan?", default=True):
            raise Back()

    def run(self, app_settings):
        """Question → confirm → scan → results loop. Back on the first question
        propagates to the menu."""
        self.settings = app_settings
        state = {}
        while True:
            header(self.title, self.description)
            run_steps(self.steps() + [self._confirm], state)
            section("SCAN")
            self.execute(state)
            if after_scan() == "menu":
                return


def advanced_step(fields):
    """Optional tuning step: asks only if the user opts in.

    fields: list of (state_key, label, default_fn, min, max, cast)."""
    def step(state):
        current = ", ".join(f"{label.lower()} {state.get(key, default())}"
                            for key, label, default, *_ in fields)
        theme.note(f"Options: {current}")
        if not confirm("Adjust options?", default=False):
            for key, _label, default, *_ in fields:
                state.setdefault(key, default())
            return
        from ..prompts import ask_number
        for key, label, default, low, high, cast in fields:
            state[key] = ask_number(label, state.get(key, default()), low, high, cast)
    return step


def ask_step(key, label, validate, default=None):
    def step(state):
        state[key] = ask(label, default=state.get(key, default), validate=validate)
    return step
