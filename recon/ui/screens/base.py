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
                line = describe_item(item)
                if line is not None:
                    progress.console.print(line)
            progress.advance(task)

        try:
            result.value = work(on_item)
            # Some sources finish early (a crawl with fewer pages than the cap).
            progress.update(task, total=progress.tasks[0].completed or total,
                            completed=progress.tasks[0].completed or total)
        except KeyboardInterrupt:
            result.cancelled = True
            progress.update(task, description=f"{label} [warn](cancelled)[/]")
        except Exception as exc:  # shown as a failure panel, never a traceback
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
    except Exception as exc:  # shown as a failure panel, never a traceback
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

class Outcome:
    """What a screen's execute() returns: data to save, status, a one-line summary."""

    def __init__(self, data=None, status="done", summary=""):
        self.data = data
        self.status = status      # done | cancelled | failed
        self.summary = summary    # short findings count for the full-recon table

    @classmethod
    def from_run(cls, run, data=None, summary=""):
        if run.error is not None:
            return cls(data, "failed", summary or "—")
        if run.cancelled:
            return cls(data, "cancelled", summary)
        return cls(data, "done", summary)


def after_scan(savable=False):
    console.print()
    options = [("1", "Run again"), ("2", "Main menu")]
    if savable:
        options.append(("3", "Save report"))
    options.append(("0", "Exit"))
    if theme.tier() == "compact":
        for key, label in options:
            console.print(Text.assemble(("  "), (f"[{key}]", "key"), (f" {label}", "text")))
    else:
        row = Text("  ")
        for key, label in options:
            row.append(f"[{key}]", style="key")
            row.append(f" {label}    ", style="text")
        row.rstrip()
        console.print(row)
    choice = choose("Select", [k for k, _ in options], default="2")
    if choice == "0":
        raise ExitApp()
    return {"1": "again", "2": "menu", "3": "save"}[choice]


def save_report(app_settings, kind, target, data):
    from ...modules import report
    try:
        json_path, md_path = report.save(kind, target, data, app_settings["reports_dir"] or None)
    except OSError as exc:
        theme.error(f"Could not save the report: {exc.strerror or exc}")
        return
    theme.ok(f"Saved {md_path}")
    theme.note(f"and {json_path}")


class Screen:
    key = ""
    title = ""
    menu_label = ""
    description = ""
    report_kind = None  # defaults to title

    def steps(self):
        return []

    def summary(self, state):
        return []

    def execute(self, state):
        """Run the scan, print results, return an Outcome."""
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
            outcome = self.execute(state) or Outcome()
            saved = False
            while True:
                choice = after_scan(savable=bool(outcome.data) and not saved)
                if choice != "save":
                    break
                save_report(app_settings, self.report_kind or self.title.title(),
                            state.get("target", ""), outcome.data)
                saved = True
            if choice == "menu":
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


def yes_no_step(key, label, default=True):
    def step(state):
        state[key] = confirm(label, default=state.get(key, default))
    return step


def options_menu(items):
    """Print numbered options: items = [(number, label, detail)]."""
    for number, label, detail in items:
        line = Text("    ")
        line.append(str(number), style="key")
        line.append(f"  {label:<18}", style="text")
        if theme.tier() != "compact" and detail:
            line.append(detail, style="muted")
        console.print(line, overflow="ellipsis", no_wrap=True)


def parse_multi(value, count, allow_all=True):
    """'all' or '1,3' -> sorted unique indexes (1-based)."""
    v = value.strip().lower()
    if allow_all and v in ("all", "a", "*"):
        return list(range(1, count + 1))
    picked = []
    for part in v.replace(" ", ",").split(","):
        if not part:
            continue
        if not part.isdigit() or not 1 <= int(part) <= count:
            raise ValueError(f"Choose numbers 1-{count}, e.g. 1,3" + (" — or 'all'." if allow_all else "."))
        if int(part) not in picked:
            picked.append(int(part))
    if not picked:
        raise ValueError("Select at least one option.")
    return sorted(picked)


def show_list(title, items, limit=None, style="text"):
    """Print a titled bullet list, truncated with a note."""
    if not items:
        return
    limit = limit or (12 if theme.tier() == "compact" else 25)
    console.print()
    console.print(Text(f"  {title}  ", style="muted").append(f"{len(items)}", style="accent"))
    for item in items[:limit]:
        console.print(theme.hanging(theme.glyph("dot"), "faint", Text(str(item), style=style)))
    if len(items) > limit:
        theme.note(f"… {len(items) - limit} more (save the report to keep the full list)")


def check_mark(ok_value):
    if ok_value:
        return Text("✓" if theme.unicode_ok() else "yes", style="ok")
    return Text("✗" if theme.unicode_ok() else "no", style="err")
