"""DAK RECON brand: the nested-triangle mark and the block wordmark.

The mark is two nested triangles around a solid core: the outer frame is the
perimeter, the inner one the scope, the core the target. Every variant is
symmetrical, uses only box-drawing and block characters, and has an ASCII
fallback for terminals that are not UTF-8.
"""
from rich.align import Align
from rich.console import Group
from rich.text import Text

from .theme import unicode_ok
from .. import __version__

# Each row pairs glyphs with a style mask:
# o = outer frame, i = inner frame, c = core, b = base line.
_MARK_FULL = [
    ("       ╱╲       ", "       oo       "),
    ("      ╱  ╲      ", "      o  o      "),
    ("     ╱ ╱╲ ╲     ", "     o ii o     "),
    ("    ╱ ╱  ╲ ╲    ", "    o i  i o    "),
    ("   ╱ ╱ ▄▄ ╲ ╲   ", "   o i cc i o   "),
    ("  ╱ ╱ ▐██▌ ╲ ╲  ", "  o i cccc i o  "),
    (" ╱ ╱────────╲ ╲ ", " o iiiiiiiiii o "),
    ("╱──────────────╲", "obbbbbbbbbbbbbbo"),
]

_MARK_FULL_ASCII = [
    ("       /\\       ", "       oo       "),
    ("      /  \\      ", "      o  o      "),
    ("     / /\\ \\     ", "     o ii o     "),
    ("    / /  \\ \\    ", "    o i  i o    "),
    ("   / / ## \\ \\   ", "   o i cc i o   "),
    ("  / / #### \\ \\  ", "  o i cccc i o  "),
    (" / /________\\ \\ ", " o iiiiiiiiii o "),
    ("/______________\\", "obbbbbbbbbbbbbbo"),
]

_MARK_MINI = [
    ("  ╱╲  ", "  oo  "),
    (" ╱▄▄╲ ", " occo "),
    ("╱────╲", "obbbbo"),
]

_MARK_MINI_ASCII = [
    ("  /\\  ", "  oo  "),
    (" /##\\ ", " occo "),
    ("/____\\", "obbbbo"),
]

_STYLES = {"o": "brand", "i": "accent", "c": "bold #ffffff", "b": "brand.dim"}

# Two-row block wordmark.
_LETTERS = {
    "D": ("█▀▄", "█▄▀"),
    "A": ("▄▀█", "█▀█"),
    "K": ("█▄▀", "█ █"),
    "R": ("█▀█", "█▀▄"),
    "E": ("█▀▀", "██▄"),
    "C": ("█▀▀", "█▄▄"),
    "O": ("█▀█", "█▄█"),
    "N": ("█▄ █", "█ ▀█"),
}

TAGLINE = "RECONNAISSANCE TOOLKIT"


def _render_rows(rows):
    lines = []
    for glyphs, mask in rows:
        line = Text(no_wrap=True)
        for ch, m in zip(glyphs, mask):
            line.append(ch, style=_STYLES.get(m, ""))
        lines.append(line)
    return Text("\n").join(lines)


def mark(size="full"):
    """The triangle mark as Text. size: "full" (8 rows) or "mini" (3 rows)."""
    uni = unicode_ok()
    if size == "mini":
        return _render_rows(_MARK_MINI if uni else _MARK_MINI_ASCII)
    return _render_rows(_MARK_FULL if uni else _MARK_FULL_ASCII)


def _word(text):
    top, bottom = [], []
    for ch in text:
        t, b = _LETTERS[ch]
        top.append(t)
        bottom.append(b)
    return " ".join(top), " ".join(bottom)


def wordmark():
    """'DAK RECON' in two-row block letters (plain spaced text without UTF-8)."""
    if not unicode_ok():
        text = Text(no_wrap=True)
        text.append("D A K", style="strong")
        text.append("   ")
        text.append("R E C O N", style="brand.bold")
        return text
    dak, recon = _word("DAK"), _word("RECON")
    lines = []
    for row in range(2):
        line = Text(no_wrap=True)
        line.append(dak[row], style="strong")
        line.append("   ")
        line.append(recon[row], style="brand.bold")
        lines.append(line)
    return Text("\n").join(lines)


def spaced(text):
    return " ".join(text)


def tagline(compact=False):
    line = Text(no_wrap=True, overflow="ellipsis")
    line.append(TAGLINE if compact else spaced(TAGLINE), style="muted")
    return line


def version_line():
    line = Text(no_wrap=True, overflow="ellipsis")
    line.append(f"v{__version__}", style="accent")
    line.append("  ·  ", style="faint")
    line.append("authorized security testing only", style="muted")
    return line


def inline_brand():
    """One-line brand for screen headers: '▲ DAK RECON'."""
    line = Text(no_wrap=True)
    line.append(("▲" if unicode_ok() else "^") + " ", style="brand")
    line.append("DAK ", style="strong")
    line.append("RECON", style="brand.bold")
    return line


def lockup(layout, small=False):
    """Logo + wordmark arranged for a layout tier ('wide', 'normal', 'compact').
    ``small`` uses the 3-row mark when vertical space is tight."""
    from rich.table import Table

    if layout == "wide":
        if small:
            right = Group(wordmark(), tagline())
        else:
            right = Group(Text(""), wordmark(), Text(""), tagline(), version_line())
        grid = Table.grid(padding=(0, 4))
        grid.add_column(no_wrap=True)
        grid.add_column(vertical="middle")
        grid.add_row(mark("mini" if small else "full"), right)
        return Align.center(grid)
    if layout == "normal" and not small:
        return Group(
            Align.center(mark("full")),
            Text(""),
            Align.center(wordmark()),
            Align.center(tagline(compact=True)),
        )
    title = Text(no_wrap=True)
    title.append("D A K   ", style="strong")
    title.append("R E C O N", style="brand.bold")
    return Group(Align.center(mark("mini")), Align.center(title), Align.center(tagline(compact=True)))
