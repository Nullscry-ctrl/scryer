"""Scryer desktop app (Windows window UI). `session` holds the UI-free scan logic."""
from __future__ import annotations


def launch() -> int:
    """Open the Scryer window. Imported lazily so the CLI never needs Tk."""
    from scryer.gui.app import run_app
    return run_app()
