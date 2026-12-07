"""Command-line interface (interactive menu and non-interactive subcommands)."""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from typing import Callable, Sequence

from src.analyzer import analyze_password
from src.display import (
    DisplayConfig,
    print_banner,
    print_error,
    print_generated_password,
    print_info,
    print_menu,
    print_strength_result,
    print_success,
    resolve_display_config,
)
from src.generator import generate_memorable_password, generate_password
from src.models import (
    DEFAULT_PASSPHRASE_SEPARATOR,
    DEFAULT_PASSPHRASE_WORDS,
    DEFAULT_PASSWORD_LENGTH,
    MAX_PASSPHRASE_WORDS,
    MAX_PASSWORD_LENGTH,
    MIN_PASSPHRASE_WORDS,
    MIN_PASSWORD_LENGTH,
)


def ask(prompt: str, *, strip: bool = True) -> str | None:
    """Read a line from stdin. Returns None on EOF so callers exit cleanly."""
    try:
        value = input(prompt)
    except EOFError:
        return None
    return value.strip() if strip else value


def ask_secret(prompt: str, *, show_input: bool = False) -> str | None:
    """Read a password without echoing in interactive TTYs unless show_input is True."""
    try:
        if not show_input and sys.stdin.isatty():
            return getpass.getpass(prompt)
        return input(prompt)
    except EOFError:
        return None


def ask_yes_no(prompt: str, default: bool = True, config: DisplayConfig | None = None) -> bool:
    """Ask a yes/no question with explicit validation and default fallback."""
    suffix = " [Y/n]: " if default else " [y/N]: "
    while True:
        answer = ask(prompt + suffix)
        if answer is None or answer == "":
            return default
        lower = answer.lower()
        if lower in ("y", "yes"):
            return True
        if lower in ("n", "no"):
            return False
        print_error("Please enter 'y' or 'n' (or press Enter for default).", config)


def ask_int(
    prompt: str,
    *,
    default: int,
    minimum: int,
    maximum: int,
    config: DisplayConfig | None = None,
) -> int:
    """Ask for an integer within [minimum, maximum], re-prompting on invalid input."""
    while True:
        raw = ask(prompt)
        if raw is None or raw == "":
            return default
        try:
            value = int(raw)
        except ValueError:
            print_error(
                f"Invalid number '{raw}'. Enter an integer between {minimum} and {maximum}.",
                config,
            )
            continue
        if value < minimum or value > maximum:
            print_error(f"Value must be between {minimum} and {maximum}.", config)
            continue
        return value


def handle_check_strength(
    config: DisplayConfig | None = None,
    *,
    show_input: bool = False,
) -> None:
    """Interactive menu option 1: check password strength."""
    cfg = config if config is not None else resolve_display_config()
    if not show_input and sys.stdin.isatty():
        print_info("Input is hidden for your privacy. Press Enter when done.", cfg)
    else:
        print_info("Enter your password below. Output will be masked.", cfg)

    password = ask_secret("  Enter password to check: ", show_input=show_input)
    if not password:
        print_error("No password entered.", cfg)
        return

    try:
        result = analyze_password(password)
        print_strength_result(password, result, cfg)
    except (TypeError, ValueError) as exc:
        print_error(str(exc), cfg)


def handle_generate_password(config: DisplayConfig | None = None) -> None:
    """Interactive menu option 2: generate a random secure password."""
    cfg = config if config is not None else resolve_display_config()
    print_info("Customize your password (press Enter to use defaults).", cfg)

    length = ask_int(
        f"  Length [{DEFAULT_PASSWORD_LENGTH}]: ",
        default=DEFAULT_PASSWORD_LENGTH,
        minimum=MIN_PASSWORD_LENGTH,
        maximum=MAX_PASSWORD_LENGTH,
        config=cfg,
    )
    use_upper = ask_yes_no("  Include uppercase letters?", default=True, config=cfg)
    use_lower = ask_yes_no("  Include lowercase letters?", default=True, config=cfg)
    use_digits = ask_yes_no("  Include numbers?", default=True, config=cfg)
    use_symbols = ask_yes_no("  Include symbols?", default=True, config=cfg)
    exclude_amb = ask_yes_no(
        "  Exclude ambiguous characters (0/O, 1/l/I)?",
        default=False,
        config=cfg,
    )

    try:
        password = generate_password(
            length=length,
            use_uppercase=use_upper,
            use_lowercase=use_lower,
            use_digits=use_digits,
            use_symbols=use_symbols,
            exclude_ambiguous=exclude_amb,
        )
        print_generated_password(password, config=cfg)
        result = analyze_password(password)
        print_info(
            f"This password scores {result['score']}/100 ({result['strength']}) "
            f"— estimated crack time: {result['crack_time_estimate']}",
            cfg,
        )
    except (TypeError, ValueError) as exc:
        print_error(str(exc), cfg)


def handle_generate_passphrase(config: DisplayConfig | None = None) -> None:
    """Interactive menu option 3: generate a memorable passphrase."""
    cfg = config if config is not None else resolve_display_config()
    print_info("A passphrase combines random words for high memorability and strength.", cfg)

    num_words = ask_int(
        f"  Number of words [{DEFAULT_PASSPHRASE_WORDS}]: ",
        default=DEFAULT_PASSPHRASE_WORDS,
        minimum=MIN_PASSPHRASE_WORDS,
        maximum=MAX_PASSPHRASE_WORDS,
        config=cfg,
    )
    raw_separator = ask(
        f"  Separator character [{DEFAULT_PASSPHRASE_SEPARATOR}]: ",
        strip=False,
    )
    separator = (
        DEFAULT_PASSPHRASE_SEPARATOR
        if raw_separator is None or raw_separator == ""
        else raw_separator
    )

    try:
        passphrase = generate_memorable_password(
            num_words=num_words,
            separator=separator,
        )
        print_generated_password(passphrase, label="Generated Passphrase", config=cfg)
        result = analyze_password(passphrase)
        print_info(
            f"This passphrase scores {result['score']}/100 ({result['strength']})",
            cfg,
        )
    except (TypeError, ValueError) as exc:
        print_error(str(exc), cfg)


def run_interactive(
    config: DisplayConfig | None = None,
    *,
    show_input: bool = False,
) -> int:
    """Run the interactive menu loop until the user exits or stdin reaches EOF."""
    cfg = config if config is not None else resolve_display_config()
    print_banner(cfg)

    handlers: dict[str, Callable[[], None]] = {
        "1": lambda: handle_check_strength(cfg, show_input=show_input),
        "2": lambda: handle_generate_password(cfg),
        "3": lambda: handle_generate_passphrase(cfg),
    }

    while True:
        print_menu(cfg)
        choice = ask("  Enter your choice: ")
        if choice is None:
            print_info("End of input reached. Exiting.", cfg)
            return 0

        if choice.lower() in ("0", "q", "quit", "exit"):
            print_success("Thanks for using Password Checker! Stay secure.\n", cfg)
            return 0

        handler = handlers.get(choice)
        if handler is not None:
            try:
                handler()
            except KeyboardInterrupt:
                print(file=cfg.stream)
                print_info("Action cancelled.", cfg)
        else:
            print_error("Invalid choice. Please enter 0, 1, 2, or 3.", cfg)


def _add_check_parser(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    check_cmd = subparsers.add_parser(
        "check",
        help="Analyze a password's strength from stdin or a secure prompt.",
    )
    check_cmd.add_argument(
        "--stdin",
        action="store_true",
        help="Read password from standard input (strips trailing newline only).",
    )
    check_cmd.add_argument("--json", action="store_true", dest="as_json", help="Output JSON.")


def _add_generate_parser(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    gen_cmd = subparsers.add_parser(
        "generate",
        help="Generate a cryptographically secure random password.",
    )
    gen_cmd.add_argument(
        "-l",
        "--length",
        type=int,
        default=DEFAULT_PASSWORD_LENGTH,
        help=f"Password length ({MIN_PASSWORD_LENGTH}-{MAX_PASSWORD_LENGTH}, default {DEFAULT_PASSWORD_LENGTH}).",
    )
    gen_cmd.add_argument("--no-upper", action="store_true", help="Exclude uppercase letters.")
    gen_cmd.add_argument("--no-lower", action="store_true", help="Exclude lowercase letters.")
    gen_cmd.add_argument("--no-digits", action="store_true", help="Exclude digits.")
    gen_cmd.add_argument("--no-symbols", action="store_true", help="Exclude symbols.")
    gen_cmd.add_argument(
        "--exclude-ambiguous",
        action="store_true",
        help="Exclude visually ambiguous characters (0, O, 1, l, I).",
    )
    gen_cmd.add_argument("--json", action="store_true", dest="as_json", help="Output JSON.")


def _add_passphrase_parser(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    phrase_cmd = subparsers.add_parser(
        "passphrase",
        help="Generate a memorable XKCD-style passphrase.",
    )
    phrase_cmd.add_argument(
        "-w",
        "--words",
        type=int,
        default=DEFAULT_PASSPHRASE_WORDS,
        help=f"Number of words ({MIN_PASSPHRASE_WORDS}-{MAX_PASSPHRASE_WORDS}, default {DEFAULT_PASSPHRASE_WORDS}).",
    )
    phrase_cmd.add_argument(
        "-s",
        "--separator",
        type=str,
        default=DEFAULT_PASSPHRASE_SEPARATOR,
        help=f"Word separator (default '{DEFAULT_PASSPHRASE_SEPARATOR}').",
    )
    phrase_cmd.add_argument(
        "--allow-repeats",
        action="store_true",
        help="Allow duplicate words in the generated passphrase.",
    )
    phrase_cmd.add_argument("--json", action="store_true", dest="as_json", help="Output JSON.")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="password-checker",
        description="Analyze password strength and generate cryptographically secure passwords or passphrases.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color output (also honored via NO_COLOR env var).",
    )
    parser.add_argument(
        "--plain",
        action="store_true",
        help="Use plain ASCII screen-reader-friendly output with no colors or box art.",
    )
    parser.add_argument(
        "--show-input",
        action="store_true",
        help="Echo typed password in interactive mode instead of hiding it.",
    )

    subparsers = parser.add_subparsers(dest="command")
    _add_check_parser(subparsers)
    _add_generate_parser(subparsers)
    _add_passphrase_parser(subparsers)
    return parser


def _run_check_subcommand(args: argparse.Namespace, config: DisplayConfig) -> int:
    if args.stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        entered = ask_secret("Enter password to check: ", show_input=args.show_input)
        password = entered if entered is not None else ""

    try:
        result = analyze_password(password)
    except (TypeError, ValueError) as exc:
        print_error(str(exc), config)
        return 1

    if args.as_json:
        print(json.dumps(result, indent=2), file=config.stream)
    else:
        print_strength_result(password, result, config)
    return 0


def _run_generate_subcommand(args: argparse.Namespace, config: DisplayConfig) -> int:
    try:
        password = generate_password(
            length=args.length,
            use_uppercase=not args.no_upper,
            use_lowercase=not args.no_lower,
            use_digits=not args.no_digits,
            use_symbols=not args.no_symbols,
            exclude_ambiguous=args.exclude_ambiguous,
        )
        result = analyze_password(password)
    except (TypeError, ValueError) as exc:
        print_error(str(exc), config)
        return 1

    if args.as_json:
        print(json.dumps({"password": password, "analysis": result}, indent=2), file=config.stream)
    else:
        print_generated_password(password, config=config)
        print_info(f"Score: {result['score']}/100 ({result['strength']})", config)
    return 0


def _run_passphrase_subcommand(args: argparse.Namespace, config: DisplayConfig) -> int:
    try:
        passphrase = generate_memorable_password(
            num_words=args.words,
            separator=args.separator,
            unique_words=not args.allow_repeats,
        )
        result = analyze_password(passphrase)
    except (TypeError, ValueError) as exc:
        print_error(str(exc), config)
        return 1

    if args.as_json:
        print(
            json.dumps({"passphrase": passphrase, "analysis": result}, indent=2),
            file=config.stream,
        )
    else:
        print_generated_password(passphrase, label="Generated Passphrase", config=config)
        print_info(f"Score: {result['score']}/100 ({result['strength']})", config)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for both interactive and subcommand CLI execution."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    config = resolve_display_config(no_color=args.no_color, plain=args.plain)

    if args.command is None:
        return run_interactive(config, show_input=args.show_input)
    if args.command == "check":
        return _run_check_subcommand(args, config)
    if args.command == "generate":
        return _run_generate_subcommand(args, config)
    if args.command == "passphrase":
        return _run_passphrase_subcommand(args, config)

    parser.print_help(config.stream)
    return 2
