"""Input helpers. Every prompt understands the same navigation keys:

    b      go back one step
    m      return to the main menu
    Ctrl+C cancel the current screen (returns to the main menu)
    Ctrl+D exit
"""
from rich.text import Text

from . import theme
from .errors import Back, ExitApp, ToMenu

NAV_HINT = "b back  ·  m menu  ·  ctrl+c cancel"


def _read(label, default=None):
    prompt = Text("  ")
    prompt.append(theme.glyph("info") + " ", style="accent")
    prompt.append(label, style="strong")
    if default not in (None, ""):
        prompt.append(f" [{default}]", style="muted")
    prompt.append(" ", style="")
    try:
        return theme.console.input(prompt)
    except EOFError:
        raise ExitApp() from None


def _navigation(raw):
    value = raw.strip().lower()
    if value in ("b", "back"):
        raise Back()
    if value in ("m", "menu"):
        raise ToMenu()


def ask(label, default=None, validate=None, required=True):
    """Ask for text. ``validate`` turns the raw string into a value or raises
    ValueError with a message shown to the user before asking again."""
    while True:
        raw = _read(label, default)
        _navigation(raw)
        value = raw.strip()
        if not value:
            if default is not None:
                value = str(default)
            elif required:
                theme.error("A value is required here.")
                continue
        if validate is None:
            return value
        try:
            return validate(value)
        except ValueError as exc:
            theme.error(str(exc))


def ask_number(label, default, minimum, maximum, cast=int):
    def check(value):
        try:
            number = cast(value)
        except ValueError:
            raise ValueError(f"Enter a number between {minimum} and {maximum}.") from None
        if not minimum <= number <= maximum:
            raise ValueError(f"Enter a number between {minimum} and {maximum}.")
        return number
    return ask(label, default=default, validate=check)


def confirm(label, default=False):
    hint = "Y/n" if default else "y/N"
    def check(value):
        v = value.lower()
        if v in ("y", "yes"):
            return True
        if v in ("n", "no"):
            return False
        raise ValueError("Answer y or n.")
    return ask(f"{label} ({hint})", default="y" if default else "n", validate=check)


def choose(label, options, default=None):
    """Pick one of ``options`` (strings such as "1", "2", "0"). Accepts "01" for "1".
    Invalid choices show an error and ask again."""
    normalized = {opt.lstrip("0") or "0": opt for opt in options}
    def check(value):
        key = value.lstrip("0") or "0"
        if key in normalized:
            return normalized[key]
        raise ValueError(f"'{value}' is not an option. Choose {', '.join(options)}.")
    return ask(label, default=default, validate=check)


def wait_for_enter(label="Press Enter to continue"):
    raw = _read(label)
    _navigation(raw)


def nav_hint():
    line = Text("  " + NAV_HINT, style="faint", no_wrap=True, overflow="ellipsis")
    theme.console.print(line)


def run_steps(steps, state):
    """Run question steps in order. ``b`` inside a step returns to the previous
    step; ``b`` on the first step leaves the screen (raises Back)."""
    index = 0
    while index < len(steps):
        try:
            steps[index](state)
            index += 1
        except Back:
            if index == 0:
                raise
            index -= 1
