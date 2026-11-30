"""Navigation signals and error presentation for the interactive interface."""
from rich.panel import Panel
from rich.text import Text

from . import theme


class Navigate(Exception):
    """Base class for navigation requests raised from prompts."""


class Back(Navigate):
    """Go back one step (or to the previous screen from the first step)."""


class ToMenu(Navigate):
    """Abandon the current screen and return to the main menu."""


class ExitApp(Navigate):
    """Leave the application."""


def show_failure(title, exc):
    """Render a scan failure (network, DNS, validation) as a bordered panel."""
    body = Text(str(exc) or exc.__class__.__name__, style="text")
    theme.console.print()
    theme.console.print(Panel(
        body,
        title=Text(f" {title} ", style="err"),
        title_align="left",
        border_style="err",
        box=theme.PANEL_BOX,
        padding=(0, 2),
        width=theme.content_width(),
    ))
