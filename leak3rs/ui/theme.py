"""Terminal theme: palette, shared console, layout tiers and status messages."""
from rich import box
from rich.console import Console
from rich.text import Text
from rich.theme import Theme

# Dark-terminal palette: emerald brand, cyan accent, white text, muted grays.
PALETTE = {
    "brand": "#10b981",
    "brand.dim": "#047857",
    "accent": "#22d3ee",
    "text": "#e5e7eb",
    "muted": "#8b949e",
    "faint": "#3f4650",
    "ok": "#34d399",
    "warn": "#fbbf24",
    "err": "#f87171",
}

THEME = Theme({
    "brand": PALETTE["brand"],
    "brand.bold": f"bold {PALETTE['brand']}",
    "brand.dim": PALETTE["brand.dim"],
    "accent": PALETTE["accent"],
    "accent.bold": f"bold {PALETTE['accent']}",
    "text": PALETTE["text"],
    "strong": f"bold {PALETTE['text']}",
    "muted": PALETTE["muted"],
    "faint": PALETTE["faint"],
    "ok": PALETTE["ok"],
    "warn": PALETTE["warn"],
    "err": PALETTE["err"],
    "key": f"bold {PALETTE['brand']}",
    "border": PALETTE["faint"],
    "border.brand": PALETTE["brand.dim"],
    "progress.elapsed": PALETTE["muted"],
    "progress.percentage": PALETTE["accent"],
    "bar.complete": PALETTE["brand"],
    "bar.finished": PALETTE["brand"],
    "bar.back": PALETTE["faint"],
    "rule.line": PALETTE["faint"],
    "prompt.default": PALETTE["muted"],
})

class _AsciiOut:
    """stdout wrapper for terminals that are not UTF-8 (rare, e.g. legacy code
    pages): maps the interface's symbols to ASCII instead of crashing."""

    MAP = str.maketrans({
        "·": "-", "—": "-", "→": "->", "─": "-", "━": "-", "╺": "-", "╸": "-",
        "›": ">", "▸": ">", "►": ">", "●": "*", "▲": "^", "✕": "x", "×": "x",
        "✓": "+", "✗": "x", "√": "+", "…": "...", "←": "<-",
    })

    def __init__(self, stream):
        self._stream = stream
        self.encoding = getattr(stream, "encoding", "ascii") or "ascii"

    def write(self, text):
        text = text.translate(self.MAP)
        return self._stream.write(text.encode(self.encoding, "replace").decode(self.encoding))

    def __getattr__(self, name):
        return getattr(self._stream, name)


def _make_console():
    import sys
    encoding = (getattr(sys.stdout, "encoding", "") or "").lower()
    if encoding.startswith("utf"):
        return Console(theme=THEME, highlight=False)
    return Console(theme=THEME, highlight=False, file=_AsciiOut(sys.stdout))


console = _make_console()

# Panels and tables share one border language.
PANEL_BOX = box.ROUNDED
TABLE_BOX = box.SIMPLE_HEAD

# Layout override set from Settings: "auto", "compact" or "wide".
_layout_override = {"mode": "auto"}


def set_layout(mode):
    _layout_override["mode"] = mode if mode in ("auto", "compact", "wide") else "auto"


def unicode_ok():
    encoding = (console.encoding or "").lower()
    return encoding.startswith("utf")


def legacy_windows_console():
    """The classic Windows console (cmd.exe / PowerShell window, not Windows
    Terminal or VS Code). Its default fonts lack some symbols, so a few glyphs
    switch to safe equivalents there."""
    import os
    if os.environ.get("LEAK3RS_SAFE_GLYPHS"):
        return True
    if os.name != "nt":
        return False
    return not (os.environ.get("WT_SESSION") or os.environ.get("TERM_PROGRAM")
                or os.environ.get("ConEmuANSI") == "ON")


def wide_glyphs_ok():
    """Diagonal box-drawing (╱ ╲) and ✓ ✗ ✕ render everywhere except the
    classic Windows console fonts."""
    return not legacy_windows_console()


def tier():
    """Return "wide", "normal" or "compact" from terminal width (or the override)."""
    mode = _layout_override["mode"]
    width = console.width
    if mode == "compact":
        return "compact"
    if mode == "wide" and width >= 70:
        return "wide"
    if width >= 76:
        return "wide"
    if width >= 52:
        return "normal"
    return "compact"


def content_width(maximum=96):
    """Width for panels: fill small screens, cap on large ones."""
    return max(20, min(console.width, maximum))


def spinner():
    # Braille spinners are missing from classic Windows console fonts.
    return "dots" if unicode_ok() and wide_glyphs_ok() else "line"


_GLYPHS = {
    "uni": {"ok": "●", "warn": "▲", "err": "✕", "info": "›", "arrow": "▸", "dot": "·",
            "mark": "▲", "yes": "✓", "no": "✗"},
    # Characters present in Consolas / Lucida Console (classic Windows console).
    "safe": {"ok": "●", "warn": "▲", "err": "×", "info": "›", "arrow": "►", "dot": "·",
             "mark": "▲", "yes": "√", "no": "×"},
    "ascii": {"ok": "+", "warn": "!", "err": "x", "info": ">", "arrow": ">", "dot": "-",
              "mark": "^", "yes": "yes", "no": "no"},
}


def glyph(name):
    if not unicode_ok():
        return _GLYPHS["ascii"][name]
    return _GLYPHS["uni" if wide_glyphs_ok() else "safe"][name]


def hanging(marker, marker_style, body):
    """Indented line whose wrapped text stays aligned after the marker."""
    from rich.padding import Padding
    from rich.table import Table

    grid = Table.grid(padding=(0, 1))
    grid.add_column(no_wrap=True)
    grid.add_column(overflow="fold")
    grid.add_row(Text(marker, style=marker_style), body)
    return Padding(grid, (0, 0, 0, 2))


def _message(kind, style, text):
    # Plain strings are never parsed as markup: they often carry user input or
    # exception text such as "[Errno -2]".
    body = Text(text, style="text") if isinstance(text, str) else text
    console.print(hanging(glyph(kind), style, body))


def note(text):
    from rich.padding import Padding
    console.print(Padding(Text(text, style="faint"), (0, 0, 0, 2)))


def ok(text):
    _message("ok", "ok", text)


def warn(text):
    _message("warn", "warn", text)


def error(text):
    _message("err", "err", text)


def info(text):
    _message("info", "accent", text)
