"""Interactive terminal interface for LEAK3RS (launched by `leak3rs` with no command)."""


def launch():
    from .app import run
    return run()
