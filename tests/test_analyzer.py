"""Comprehensive unit, security, and regression tests for src.analyzer."""

from __future__ import annotations

import unittest

from src.analyzer import (
    analyze_password,
    calculate_entropy,
    calculate_shannon_entropy,
    estimate_crack_time,
    has_repeated_pattern,
    has_sequential_chars,
    is_common_password,
)
from src.models import MAX_ANALYZE_LENGTH


class TestAnalyzerSecurityAndRegressions(unittest.TestCase):
    def test_readme_example_password123_is_very_weak(self) -> None:
        """Regression: 'password123' must be flagged as a common password, not Moderate."""
        result = analyze_password("password123")
        self.assertLessEqual(result["score"], 10)
        self.assertEqual(result["strength"], "Very Weak")
        self.assertTrue(any("common" in issue.lower() for issue in result["issues"]))
        self.assertIn("Instantly", result["crack_time_estimate"])

    def test_leetspeak_common_passwords_detected(self) -> None:
        """Obfuscated common passwords like P@ssw0rd or adm1n must be caught."""
        for weak in ("P@ssw0rd", "pa55w0rd", "adm1n", "L3tm31n"):
            exact, _ = is_common_password(weak)
            self.assertTrue(exact, f"Expected {weak!r} to be detected as common")
            result = analyze_password(weak)
            self.assertLessEqual(result["score"], 10)

    def test_common_base_word_with_year_and_symbol_penalized(self) -> None:
        """Common words with trivial suffixes like 'Password2026!' must be capped."""
        for variant in ("Password2026!", "Welcome99!", "Qwerty!2025"):
            exact, base = is_common_password(variant)
            self.assertFalse(exact)
            self.assertTrue(base, f"Expected {variant!r} to match common base word")
            result = analyze_password(variant)
            self.assertLessEqual(result["score"], 20)
            self.assertEqual(result["crack_time_estimate"], "Instantly (common password)")

    def test_reverse_sequential_patterns_detected(self) -> None:
        """Reverse sequences like 4321, dcba, rewq must be detected."""
        for pw in ("my4321pass", "zzdcbazz", "xxrewqxx", "aa9876bb"):
            self.assertTrue(
                has_sequential_chars(pw),
                f"Expected reverse sequence in {pw!r} to be detected",
            )

    def test_repeated_short_patterns_detected(self) -> None:
        """Repeated short substrings like ababab or 123123123 must be flagged."""
        self.assertTrue(has_repeated_pattern("ababab"))
        self.assertTrue(has_repeated_pattern("X123123123Y"))
        self.assertFalse(has_repeated_pattern("Xk9$mPq2#vL5"))

        result = analyze_password("Ab!Ab!Ab!Ab!")
        self.assertTrue(any("repeated" in issue.lower() for issue in result["issues"]))

    def test_shannon_entropy_distinguishes_repetition_from_randomness(self) -> None:
        """Repeated chars have 0 Shannon entropy even when pool entropy is non-zero."""
        self.assertEqual(calculate_shannon_entropy(""), 0.0)
        self.assertEqual(calculate_shannon_entropy("aaaaaaaaaaaa"), 0.0)
        self.assertGreater(calculate_shannon_entropy("Xk9$mPq2#vL5nR8!"), 50.0)

        rep_result = analyze_password("aaaaaaaaaaaa")
        self.assertEqual(rep_result["shannon_entropy"], 0.0)
        self.assertEqual(rep_result["crack_time_estimate"], "Instantly")

    def test_crack_time_estimation_scales(self) -> None:
        """Crack-time estimator covers all human-readable tiers without overflow."""
        self.assertEqual(estimate_crack_time(0.0), "Instantly")
        self.assertEqual(estimate_crack_time(20.0), "Instantly")
        self.assertEqual(estimate_crack_time(50.0, is_common=True), "Instantly (common password)")
        self.assertIn("seconds", estimate_crack_time(36.0))
        self.assertIn("minutes", estimate_crack_time(42.0))
        self.assertIn("hours", estimate_crack_time(48.0))
        self.assertIn("days", estimate_crack_time(53.0))
        self.assertIn("months", estimate_crack_time(57.0))
        self.assertIn("years", estimate_crack_time(63.0))
        self.assertEqual(estimate_crack_time(120.0), "Centuries+")
        self.assertEqual(estimate_crack_time(5000.0), "Centuries+")

    def test_type_and_length_bounds_validation(self) -> None:
        """Non-string inputs raise TypeError; overly long inputs raise ValueError."""
        for bad in (None, 12345, b"secret", ["a", "b"]):
            with self.assertRaises(TypeError):
                analyze_password(bad)  # type: ignore[arg-type]
            with self.assertRaises(TypeError):
                calculate_entropy(bad)  # type: ignore[arg-type]

        with self.assertRaisesRegex(ValueError, "maximum"):
            analyze_password("a" * (MAX_ANALYZE_LENGTH + 1))

        # Exact boundary must succeed without error.
        boundary = analyze_password("a" * MAX_ANALYZE_LENGTH)
        self.assertEqual(boundary["length"], MAX_ANALYZE_LENGTH)

    def test_whitespace_and_unicode_handled_safely(self) -> None:
        """Leading/trailing spaces and Unicode characters are preserved and classified."""
        spaced = analyze_password("  Xk9$mPq2  ")
        self.assertEqual(spaced["length"], 12)
        self.assertTrue(spaced["char_types"]["symbols"])

        unicode_pw = analyze_password("Kα9$mPq2#vL5λR8!")
        self.assertEqual(unicode_pw["length"], 16)
        self.assertGreaterEqual(unicode_pw["score"], 80)


if __name__ == "__main__":
    unittest.main()
