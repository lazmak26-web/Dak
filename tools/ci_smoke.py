"""CI: render the dashboard and every screen header in several layouts without
a terminal, and fail on any exception or missing glyph mapping."""
import io
import os

from rich.console import Console

import leak3rs.ui.theme as theme


def render(width, safe=False):
    if safe:
        os.environ["LEAK3RS_SAFE_GLYPHS"] = "1"
    else:
        os.environ.pop("LEAK3RS_SAFE_GLYPHS", None)
    theme.console = Console(theme=theme.THEME, record=True, width=width, height=60,
                            color_system="truecolor", file=io.StringIO())
    from leak3rs.ui import app
    from leak3rs.ui.screens import ALL, base
    app.console = base.console = theme.console
    theme.console.clear = lambda *a, **k: None
    app.dashboard()
    for screen in ALL:
        base.header(screen.title, getattr(screen, "description", ""))
    text = theme.console.export_text()
    assert "SETTINGS" in text and "Full Recon" in text, text
    if safe:
        for ch in "✓✗✕╱╲⠋":
            assert ch not in text, f"unsafe glyph {ch!r} in classic-console mode"
    print(f"ok width={width} safe={safe} lines={len(text.splitlines())}")


for width in (100, 64, 40):
    render(width)
render(90, safe=True)
