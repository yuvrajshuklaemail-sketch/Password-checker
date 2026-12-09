"""Tests for accessible, ANSI-safe terminal rendering in src.display."""

from __future__ import annotations

import io
import os
import unittest
from unittest.mock import patch

from src.analyzer import analyze_password
from src.display import (
    DisplayConfig,
    mask_password,
    print_banner,
    print_error,
    print_generated_password,
    print_info,
    print_menu,
    print_strength_result,
    print_success,
    resolve_display_config,
    sanitize_terminal_text,
)


class TestDisplaySecurityAndAccessibility(unittest.TestCase):
    def test_mask_password_leaks_zero_characters(self) -> None:
        """Masking must never reveal characters of short or long passwords."""
        self.assertEqual(mask_password(""), "")
        self.assertEqual(mask_password("ab"), "**")
        self.assertEqual(mask_password("secret"), "******")
        self.assertNotIn("s", mask_password("secret"))
        long_mask = mask_password("a" * 50)
        self.assertEqual(long_mask, "*" * 24 + "...")

    def test_sanitize_terminal_text_blocks_ansi_and_control_injection(self) -> None:
        """ANSI CSI/OSC escape sequences and control characters are stripped."""
        malicious = "\x1b[31mRED\x1b[0m\x1b]0;pwned\x07\r\nSAFE\x07"
        self.assertEqual(sanitize_terminal_text(malicious), "REDSAFE")

    def test_resolve_display_config_honors_no_color_env_and_non_tty(self) -> None:
        """NO_COLOR env var and non-TTY streams automatically disable ANSI colors."""
        buf = io.StringIO()
        cfg = resolve_display_config(stream=buf)
        self.assertFalse(cfg.use_color)

        class FakeTTY(io.StringIO):
            def isatty(self) -> bool:
                return True

        tty = FakeTTY()
        with patch.dict(os.environ, {"NO_COLOR": "1"}):
            self.assertFalse(resolve_display_config(stream=tty).use_color)

        with patch.dict(os.environ, {}, clear=True):
            self.assertTrue(resolve_display_config(stream=tty).use_color)
            self.assertFalse(resolve_display_config(no_color=True, stream=tty).use_color)
            self.assertFalse(resolve_display_config(plain=True, stream=tty).use_color)

    def test_plain_mode_is_pure_ascii_and_screen_reader_friendly(self) -> None:
        """Plain mode emits pure ASCII, no ANSI codes, and explicit text labels."""
        buf = io.StringIO()
        cfg = DisplayConfig(use_color=False, plain=True, stream=buf)

        print_banner(cfg)
        print_menu(cfg)
        result = analyze_password("password123")
        print_strength_result("password123", result, cfg)
        print_generated_password("Xk9$mPq2#vL5nR8!", config=cfg)
        print_error("Sample error", cfg)
        print_info("Sample info", cfg)
        print_success("Sample ok", cfg)

        output = buf.getvalue()
        self.assertNotIn("\033[", output)
        self.assertIn("[PASS]", output)
        self.assertIn("[MISS]", output)
        self.assertIn("[ERROR]", output)
        self.assertIn("[INFO]", output)
        self.assertIn("[OK]", output)
        self.assertIn("Crack Time", output)
        self.assertNotIn("pa*********", output)  # Must not leak first 2 chars

    def test_colored_mode_still_includes_explicit_text_labels(self) -> None:
        """Never rely on color alone: colored mode still prints [PASS]/[MISS] labels."""
        buf = io.StringIO()
        cfg = DisplayConfig(use_color=True, plain=False, stream=buf)
        result = analyze_password("Xk9$mPq2#vL5nR8!")
        print_strength_result("Xk9$mPq2#vL5nR8!", result, cfg)

        output = buf.getvalue()
        self.assertIn("\033[", output)
        self.assertIn("[PASS]", output)
        self.assertNotIn("\033[90m", output)  # No low-contrast dark gray on primary text

    def test_generated_password_sanitizes_control_sequences(self) -> None:
        """Malicious escape sequences passed to display helpers are neutralized."""
        buf = io.StringIO()
        cfg = DisplayConfig(use_color=False, plain=True, stream=buf)
        print_generated_password("\x1b[2Jhello", label="Test\x1b[31mLabel", config=cfg)
        output = buf.getvalue()
        self.assertNotIn("\x1b", output)
        self.assertIn("hello", output)
        self.assertIn("TestLabel", output)


if __name__ == "__main__":
    unittest.main()
