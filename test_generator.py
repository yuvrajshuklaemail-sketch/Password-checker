"""Comprehensive unit, validation, DoS-bound, and statistical tests for src.generator."""

from __future__ import annotations

import unittest

from src.generator import generate_memorable_password, generate_password
from src.models import (
    AMBIGUOUS_CHARS,
    MAX_PASSPHRASE_WORDS,
    MAX_PASSWORD_LENGTH,
    MAX_SEPARATOR_LENGTH,
    SAFE_SYMBOLS,
)
from src.wordlists import PASSPHRASE_WORDS


class TestPasswordGeneratorHardening(unittest.TestCase):
    def test_minimum_length_guarantees_all_four_classes(self) -> None:
        """At length=4 with all 4 classes enabled, every class appears exactly once."""
        for _ in range(25):
            pw = generate_password(
                length=4,
                use_uppercase=True,
                use_lowercase=True,
                use_digits=True,
                use_symbols=True,
            )
            self.assertEqual(len(pw), 4)
            self.assertTrue(any(c.islower() for c in pw))
            self.assertTrue(any(c.isupper() for c in pw))
            self.assertTrue(any(c.isdigit() for c in pw))
            self.assertTrue(any(c in SAFE_SYMBOLS for c in pw))

    def test_max_length_boundary_and_dos_guard(self) -> None:
        """Maximum allowed length succeeds; length above cap raises ValueError."""
        pw = generate_password(length=MAX_PASSWORD_LENGTH)
        self.assertEqual(len(pw), MAX_PASSWORD_LENGTH)

        with self.assertRaisesRegex(ValueError, "exceed"):
            generate_password(length=MAX_PASSWORD_LENGTH + 1)

    def test_rejects_non_int_and_bool_length(self) -> None:
        """Bool and non-int values for length must raise TypeError."""
        for bad in (True, False, "16", 16.5, None):
            with self.assertRaises(TypeError):
                generate_password(length=bad)  # type: ignore[arg-type]

    def test_exclude_ambiguous_across_many_samples(self) -> None:
        """No ambiguous character appears even across 50 long samples."""
        for _ in range(50):
            pw = generate_password(length=64, exclude_ambiguous=True)
            self.assertTrue(AMBIGUOUS_CHARS.isdisjoint(pw))


class TestPassphraseGeneratorHardening(unittest.TestCase):
    def test_wordlist_has_256_unique_entries(self) -> None:
        """Passphrase wordlist must provide 256 unique words (8.0 bits/word)."""
        self.assertEqual(len(PASSPHRASE_WORDS), 256)
        self.assertEqual(len(set(PASSPHRASE_WORDS)), 256)

    def test_unique_words_default_has_no_duplicates(self) -> None:
        """With unique_words=True, sampled words are distinct."""
        for _ in range(20):
            phrase = generate_memorable_password(num_words=10, separator="-")
            words = phrase.rstrip("0123456789").split("-")
            self.assertEqual(len(words), 10)
            self.assertEqual(len(set(words)), 10)

    def test_allow_repeats_option(self) -> None:
        """unique_words=False generates a valid passphrase of requested word count."""
        phrase = generate_memorable_password(num_words=6, separator=".", unique_words=False)
        words = phrase.rstrip("0123456789").split(".")
        self.assertEqual(len(words), 6)

    def test_num_words_bounds_and_type_checks(self) -> None:
        """Enforce min/max word bounds and reject bool/non-int."""
        phrase = generate_memorable_password(num_words=MAX_PASSPHRASE_WORDS)
        self.assertEqual(len(phrase.rstrip("0123456789").split("-")), MAX_PASSPHRASE_WORDS)

        with self.assertRaisesRegex(ValueError, "exceed"):
            generate_memorable_password(num_words=MAX_PASSPHRASE_WORDS + 1)

        for bad in (True, False, "4", 4.0, None):
            with self.assertRaises(TypeError):
                generate_memorable_password(num_words=bad)  # type: ignore[arg-type]

    def test_separator_validation(self) -> None:
        """Space and empty separators work; control chars, oversized, or non-str raise."""
        spaced = generate_memorable_password(num_words=4, separator=" ")
        self.assertEqual(len(spaced.rstrip("0123456789").split(" ")), 4)

        compact = generate_memorable_password(num_words=4, separator="")
        self.assertTrue(compact[-1].isdigit())

        with self.assertRaises(TypeError):
            generate_memorable_password(num_words=4, separator=123)  # type: ignore[arg-type]

        with self.assertRaisesRegex(ValueError, "exceed"):
            generate_memorable_password(num_words=4, separator="-" * (MAX_SEPARATOR_LENGTH + 1))

        for bad_sep in ("\n", "\r", "\x1b[31m", "\x00", "\t"):
            with self.assertRaisesRegex(ValueError, "control"):
                generate_memorable_password(num_words=4, separator=bad_sep)


if __name__ == "__main__":
    unittest.main()
