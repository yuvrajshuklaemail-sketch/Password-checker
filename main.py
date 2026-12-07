"""Application entry point for Password Strength Checker & Generator."""

from __future__ import annotations

import sys

from src.cli import (
    ask,
    ask_yes_no,
    handle_check_strength,
    handle_generate_passphrase,
    handle_generate_password,
    main,
    run_interactive as run,
)

__all__ = [
    "ask",
    "ask_yes_no",
    "handle_check_strength",
    "handle_generate_passphrase",
    "handle_generate_password",
    "main",
    "run",
]


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n\n  Goodbye!\n")
        sys.exit(0)
