"""Development entrypoint: launches GUI with no arguments, CLI otherwise."""

from __future__ import annotations

import sys


def main() -> int | None:
    """Route execution to the GUI when called with no args, or the Typer CLI."""
    if len(sys.argv) == 1:
        from keyblock.gui.app import main as gui_main

        return gui_main()

    from keyblock.cli.main import app

    app()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
