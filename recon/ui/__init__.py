"""Interactive terminal interface for Dak Recon (launched by `recon` with no command)."""


def launch():
    from .app import run
    return run()
