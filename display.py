"""Accessible, ANSI-safe terminal output renderer for Password Checker."""

from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass
from typing import Final, Mapping, TextIO

# Matches ANSI escape sequences (CSI and OSC) to prevent terminal escape injection.
_ANSI_ESCAPE_RE: Final[re.Pattern[str]] = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)
_CONTROL_CHAR_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f]")

_MAX_MASK_DISPLAY_LEN: Final[int] = 24
_DEFAULT_RULE_WIDTH: Final[int] = 56
_SCORE_BAR_WIDTH: Final[int] = 30


class AnsiStyle:
    """High-contrast ANSI SGR codes (omits low-contrast dark gray on primary text)."""

    RESET: Final[str] = "\033[0m"
    BOLD: Final[str] = "\033[1m"
    RED: Final[str] = "\033[91m"
    YELLOW: Final[str] = "\033[93m"
    GREEN: Final[str] = "\033[92m"
    CYAN: Final[str] = "\033[96m"
    BLUE: Final[str] = "\033[94m"


# Backward-compatible alias for any external code referencing `C`.
C = AnsiStyle

_STRENGTH_STYLES: Final[dict[str, str]] = {
    "Very Weak": AnsiStyle.RED + AnsiStyle.BOLD,
    "Weak": AnsiStyle.RED,
    "Moderate": AnsiStyle.YELLOW,
    "Strong": AnsiStyle.GREEN,
    "Very Strong": AnsiStyle.GREEN + AnsiStyle.BOLD,
}

_CHAR_TYPE_LABELS: Final[tuple[tuple[str, str], ...]] = (
    ("Lowercase (a-z)", "lowercase"),
    ("Uppercase (A-Z)", "uppercase"),
    ("Digits (0-9)", "digits"),
    ("Symbols (!@#...)", "symbols"),
)


@dataclass(frozen=True)
class DisplayConfig:
    """Rendering options supporting NO_COLOR, TTY detection, and screen-reader plain mode."""

    use_color: bool = True
    plain: bool = False
    stream: TextIO = sys.stdout


def resolve_display_config(
    *,
    no_color: bool = False,
    plain: bool = False,
    stream: TextIO | None = None,
) -> DisplayConfig:
    """Build a DisplayConfig honoring NO_COLOR, TTY detection, and plain-mode flags."""
    target_stream = stream if stream is not None else sys.stdout
    env_no_color = bool(os.environ.get("NO_COLOR", ""))
    is_tty = bool(getattr(target_stream, "isatty", lambda: False)())
    use_color = not (no_color or plain or env_no_color or not is_tty)
    return DisplayConfig(use_color=use_color, plain=plain, stream=target_stream)


def sanitize_terminal_text(text: str) -> str:
    """Strip ANSI escape sequences and control characters before terminal output."""
    without_ansi = _ANSI_ESCAPE_RE.sub("", text)
    return _CONTROL_CHAR_RE.sub("", without_ansi)


def mask_password(password: str) -> str:
    """Fully mask a password to avoid leaking characters on screen or scrollback."""
    if not password:
        return ""
    masked_len = min(len(password), _MAX_MASK_DISPLAY_LEN)
    suffix = "..." if len(password) > _MAX_MASK_DISPLAY_LEN else ""
    return ("*" * masked_len) + suffix


def _style(text: str, code: str, config: DisplayConfig) -> str:
    if not config.use_color or not code:
        return text
    return f"{code}{text}{AnsiStyle.RESET}"


def _write(line: str, config: DisplayConfig) -> None:
    print(line, file=config.stream)


def _rule(config: DisplayConfig, width: int = _DEFAULT_RULE_WIDTH) -> None:
    char = "-" if config.plain else "─"
    _write(char * width, config)


def _get_config(config: DisplayConfig | None) -> DisplayConfig:
    return config if config is not None else resolve_display_config()


def print_banner(config: DisplayConfig | None = None) -> None:
    """Print the application welcome banner."""
    cfg = _get_config(config)
    if cfg.plain:
        _write("", cfg)
        _write("=" * 52, cfg)
        _write("  Password Strength Checker & Generator", cfg)
        _write("  Entropy Analysis | Secure Password & Passphrase Tool", cfg)
        _write("=" * 52, cfg)
        return

    banner = (
        "\n"
        "╔══════════════════════════════════════════════════╗\n"
        "║   Password Strength Checker & Generator          ║\n"
        "║   Entropy Analysis · Secure Generation           ║\n"
        "╚══════════════════════════════════════════════════╝"
    )
    _write(_style(banner, AnsiStyle.CYAN + AnsiStyle.BOLD, cfg), cfg)


def print_menu(config: DisplayConfig | None = None) -> None:
    """Print the main interactive menu options."""
    cfg = _get_config(config)
    _write("", cfg)
    _write(_style("  MAIN MENU", AnsiStyle.CYAN + AnsiStyle.BOLD, cfg), cfg)
    _rule(cfg)
    options = (
        ("1", "Check Password Strength"),
        ("2", "Generate Random Password"),
        ("3", "Generate Memorable Passphrase"),
        ("0", "Exit (or 'q')"),
    )
    for key, label in options:
        tag = _style(f"[{key}]", AnsiStyle.CYAN + AnsiStyle.BOLD, cfg)
        _write(f"  {tag}  {label}", cfg)
    _rule(cfg)


def print_strength_result(
    password: str,
    result: Mapping[str, object],
    config: DisplayConfig | None = None,
) -> None:
    """Display the complete password strength analysis with accessible text labels."""
    cfg = _get_config(config)
    strength = str(result["strength"])
    score = int(result["score"])  # type: ignore[call-overload]
    strength_code = _STRENGTH_STYLES.get(strength, "")
    masked = mask_password(password)

    _write("", cfg)
    _write(_style("  PASSWORD ANALYSIS", AnsiStyle.CYAN + AnsiStyle.BOLD, cfg), cfg)
    _rule(cfg)
    _write(f"  Password   : {masked}", cfg)
    _write(f"  Length     : {result['length']} characters", cfg)
    _write(f"  Entropy    : {result['entropy']} bits (pool)", cfg)
    if "shannon_entropy" in result:
        _write(f"  Shannon    : {result['shannon_entropy']} bits (actual)", cfg)
    if "crack_time_estimate" in result:
        crack_text = sanitize_terminal_text(str(result["crack_time_estimate"]))
        _write(f"  Crack Time : {crack_text} (at 10B guesses/sec)", cfg)
    _write("", cfg)

    filled = max(0, min(_SCORE_BAR_WIDTH, int(_SCORE_BAR_WIDTH * score / 100)))
    fill_char = "#" if cfg.plain else "█"
    empty_char = "-" if cfg.plain else "░"
    bar = (fill_char * filled) + (empty_char * (_SCORE_BAR_WIDTH - filled))

    styled_bar = _style(bar, strength_code, cfg)
    styled_score = _style(f"{score}/100", strength_code, cfg)
    styled_strength = _style(strength, strength_code, cfg)
    _write(f"  Score      : [{styled_bar}] {styled_score}", cfg)
    _write(f"  Strength   : {styled_strength}", cfg)
    _write("", cfg)

    _write("  Character Types:", cfg)
    char_types = result["char_types"]
    assert isinstance(char_types, Mapping)
    for label, key in _CHAR_TYPE_LABELS:
        present = bool(char_types[key])
        status_label = "[PASS]" if present else "[MISS]"
        status_code = AnsiStyle.GREEN if present else AnsiStyle.RED
        _write(f"    {_style(status_label, status_code, cfg)}  {label}", cfg)

    issues = result["issues"]
    assert isinstance(issues, list)
    if issues:
        _write("", cfg)
        _write(_style("  Issues Found:", AnsiStyle.RED + AnsiStyle.BOLD, cfg), cfg)
        for issue in issues:
            bullet = _style("-", AnsiStyle.RED, cfg) if cfg.plain else _style("•", AnsiStyle.RED, cfg)
            _write(f"    {bullet} {sanitize_terminal_text(str(issue))}", cfg)

    suggestions = result["suggestions"]
    assert isinstance(suggestions, list)
    _write("", cfg)
    _write(_style("  Suggestions:", AnsiStyle.YELLOW + AnsiStyle.BOLD, cfg), cfg)
    for suggestion in suggestions:
        bullet = _style("-", AnsiStyle.YELLOW, cfg) if cfg.plain else _style("•", AnsiStyle.YELLOW, cfg)
        _write(f"    {bullet} {sanitize_terminal_text(str(suggestion))}", cfg)

    _rule(cfg)


def print_generated_password(
    password: str,
    label: str = "Generated Password",
    config: DisplayConfig | None = None,
) -> None:
    """Display a freshly generated password clearly with ANSI-injection protection."""
    cfg = _get_config(config)
    safe_label = sanitize_terminal_text(label)
    safe_password = sanitize_terminal_text(password)

    _write("", cfg)
    _write(_style(f"  [OK] {safe_label}", AnsiStyle.GREEN + AnsiStyle.BOLD, cfg), cfg)
    _rule(cfg)
    _write(f"  {_style(safe_password, AnsiStyle.CYAN + AnsiStyle.BOLD, cfg)}", cfg)
    _rule(cfg)
    _write("  Tip: Copy this now — it is never saved to disk.", cfg)


def print_error(message: str, config: DisplayConfig | None = None) -> None:
    """Print an error message with explicit [ERROR] text prefix."""
    cfg = _get_config(config)
    safe_msg = sanitize_terminal_text(message)
    _write(
        _style(f"\n  [ERROR] {safe_msg}", AnsiStyle.RED + AnsiStyle.BOLD, cfg),
        cfg,
    )


def print_info(message: str, config: DisplayConfig | None = None) -> None:
    """Print an informational message with explicit [INFO] text prefix."""
    cfg = _get_config(config)
    safe_msg = sanitize_terminal_text(message)
    _write(_style(f"\n  [INFO] {safe_msg}", AnsiStyle.BLUE, cfg), cfg)


def print_success(message: str, config: DisplayConfig | None = None) -> None:
    """Print a success message with explicit [OK] text prefix."""
    cfg = _get_config(config)
    safe_msg = sanitize_terminal_text(message)
    _write(
        _style(f"\n  [OK] {safe_msg}", AnsiStyle.GREEN + AnsiStyle.BOLD, cfg),
        cfg,
    )
