"""Integration and end-to-end tests for interactive and subcommand CLI in src.cli."""

from __future__ import annotations

import io
import json
import unittest
from unittest.mock import patch

from src.cli import main, run_interactive
from src.display import DisplayConfig
from src.models import AMBIGUOUS_CHARS


class TestCLISubcommands(unittest.TestCase):
    def test_check_stdin_json(self) -> None:
        """`check --stdin --json` returns structured JSON analysis and exit code 0."""
        out = io.StringIO()
        with (
            patch("sys.stdin", io.StringIO("Xk9$mPq2#vL5nR8!\n")),
            patch("sys.stdout", out),
        ):
            code = main(["check", "--stdin", "--json"])

        self.assertEqual(code, 0)
        data = json.loads(out.getvalue())
        self.assertGreaterEqual(data["score"], 80)
        self.assertEqual(data["length"], 16)
        self.assertIn("shannon_entropy", data)
        self.assertIn("crack_time_estimate", data)

    def test_check_stdin_preserves_leading_and_trailing_spaces(self) -> None:
        """`check --stdin` strips only newline characters, preserving password spaces."""
        out = io.StringIO()
        with (
            patch("sys.stdin", io.StringIO("  my secret  \n")),
            patch("sys.stdout", out),
        ):
            code = main(["check", "--stdin", "--json"])

        self.assertEqual(code, 0)
        data = json.loads(out.getvalue())
        self.assertEqual(data["length"], 13)

    def test_check_empty_stdin_returns_error_code(self) -> None:
        """Empty password via stdin returns exit code 1 and an error message."""
        out = io.StringIO()
        with patch("sys.stdin", io.StringIO("\n")), patch("sys.stdout", out):
            code = main(["--plain", "check", "--stdin"])

        self.assertEqual(code, 1)
        self.assertIn("[ERROR]", out.getvalue())

    def test_generate_subcommand_json_and_flags(self) -> None:
        """`generate` honors length and --exclude-ambiguous flags in JSON output."""
        out = io.StringIO()
        with patch("sys.stdout", out):
            code = main(["generate", "-l", "24", "--exclude-ambiguous", "--json"])

        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        pw = payload["password"]
        self.assertEqual(len(pw), 24)
        self.assertTrue(AMBIGUOUS_CHARS.isdisjoint(pw))
        self.assertIn("score", payload["analysis"])

    def test_generate_subcommand_invalid_all_disabled(self) -> None:
        """Disabling all character types returns exit code 1."""
        out = io.StringIO()
        with patch("sys.stdout", out):
            code = main(
                [
                    "--plain",
                    "generate",
                    "--no-upper",
                    "--no-lower",
                    "--no-digits",
                    "--no-symbols",
                ]
            )
        self.assertEqual(code, 1)
        self.assertIn("[ERROR]", out.getvalue())

    def test_passphrase_subcommand_json(self) -> None:
        """`passphrase` honors word count and custom separator."""
        out = io.StringIO()
        with patch("sys.stdout", out):
            code = main(["passphrase", "-w", "5", "-s", "_", "--json"])

        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        phrase = payload["passphrase"]
        words = phrase.rstrip("0123456789").split("_")
        self.assertEqual(len(words), 5)
        self.assertEqual(len(set(words)), 5)


class TestCLIInteractiveMode(unittest.TestCase):
    def test_eof_exits_cleanly_without_infinite_loop(self) -> None:
        """Regression: EOF on stdin exits cleanly with code 0 instead of looping."""
        out = io.StringIO()
        cfg = DisplayConfig(use_color=False, plain=True, stream=out)
        with patch("builtins.input", side_effect=EOFError):
            code = run_interactive(cfg)

        self.assertEqual(code, 0)
        self.assertIn("End of input reached", out.getvalue())

    def test_interactive_full_workflow_and_input_recovery(self) -> None:
        """Exercises invalid menu choice, check, invalid int recovery, generate, passphrase, quit."""
        responses = iter(
            [
                "9",            # invalid choice
                "1",            # check strength
                "  Ab1!cdEF99 ",# password with leading/trailing spaces
                "2",            # generate password
                "abc",          # invalid integer -> should re-prompt
                "2",            # out-of-range integer -> should re-prompt
                "20",           # valid length
                "maybe",        # invalid y/n -> should re-prompt
                "y",            # uppercase
                "y",            # lowercase
                "y",            # digits
                "y",            # symbols
                "n",            # exclude ambiguous
                "3",            # generate passphrase
                "4",            # words
                " ",            # space separator (must not be stripped!)
                "q",            # quit
            ]
        )
        out = io.StringIO()
        cfg = DisplayConfig(use_color=False, plain=True, stream=out)

        with (
            patch("builtins.input", side_effect=lambda _prompt="": next(responses)),
            patch("sys.stdin", io.StringIO("")),
        ):
            code = run_interactive(cfg, show_input=True)

        self.assertEqual(code, 0)
        output = out.getvalue()
        self.assertIn("Invalid choice", output)
        self.assertIn("Length     : 13 characters", output)
        self.assertIn("Invalid number 'abc'", output)
        self.assertIn("Value must be between", output)
        self.assertIn("Please enter 'y' or 'n'", output)
        self.assertIn("Generated Password", output)
        self.assertIn("Generated Passphrase", output)
        self.assertIn("Thanks for using Password Checker", output)


if __name__ == "__main__":
    unittest.main()
