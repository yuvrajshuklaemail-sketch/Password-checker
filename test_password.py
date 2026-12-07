"""Original 33 unit tests preserved for regression coverage (unittest & pytest compatible)."""

from __future__ import annotations

import unittest

from src.analyzer import (
    analyze_password,
    calculate_entropy,
    get_character_breakdown,
    has_repeated_chars,
    has_sequential_chars,
)
from src.generator import generate_memorable_password, generate_password


class TestEntropy(unittest.TestCase):
    def test_empty_password_zero_entropy(self) -> None:
        """Empty password should have 0 entropy."""
        self.assertEqual(calculate_entropy(""), 0.0)

    def test_longer_password_higher_entropy(self) -> None:
        """Longer passwords (same char types) should have more entropy."""
        short_entropy = calculate_entropy("abc")
        long_entropy = calculate_entropy("abcdefgh")
        self.assertGreater(long_entropy, short_entropy)

    def test_more_char_types_higher_entropy(self) -> None:
        """More character variety should increase entropy for same length."""
        simple = calculate_entropy("aaaaaaaa")
        complex_pw = calculate_entropy("aB3!aB3!")
        self.assertGreater(complex_pw, simple)


class TestPatternDetection(unittest.TestCase):
    def test_detects_sequential_letters(self) -> None:
        """Should detect 'abcd' as sequential."""
        self.assertTrue(has_sequential_chars("xyzabcd123"))

    def test_detects_sequential_numbers(self) -> None:
        """Should detect '1234' as sequential."""
        self.assertTrue(has_sequential_chars("pass1234word"))

    def test_no_false_positive_on_random(self) -> None:
        """A random password should not trigger sequential detection."""
        self.assertFalse(has_sequential_chars("Xk9$mPq2"))

    def test_detects_repeated_chars(self) -> None:
        """Should detect 'aaa' as repeated characters."""
        self.assertTrue(has_repeated_chars("paaaassword"))

    def test_detects_repeated_numbers(self) -> None:
        """Should detect '111' as repeated."""
        self.assertTrue(has_repeated_chars("test111ing"))

    def test_no_false_positive_repeated(self) -> None:
        """Two same characters (not 3+) should not trigger repeated detection."""
        self.assertFalse(has_repeated_chars("hello"))


class TestCharacterBreakdown(unittest.TestCase):
    def test_detects_all_types(self) -> None:
        """Should correctly detect all 4 character types present."""
        result = get_character_breakdown("Abc123!@#")
        self.assertTrue(result["lowercase"])
        self.assertTrue(result["uppercase"])
        self.assertTrue(result["digits"])
        self.assertTrue(result["symbols"])

    def test_detects_missing_types(self) -> None:
        """Should correctly detect missing character types."""
        result = get_character_breakdown("abcdefgh")
        self.assertTrue(result["lowercase"])
        self.assertFalse(result["uppercase"])
        self.assertFalse(result["digits"])
        self.assertFalse(result["symbols"])


class TestAnalyzePassword(unittest.TestCase):
    def test_empty_password_raises(self) -> None:
        """Empty password should raise ValueError."""
        with self.assertRaisesRegex(ValueError, "empty"):
            analyze_password("")

    def test_common_password_scores_low(self) -> None:
        """A common password like 'password' should score very low."""
        result = analyze_password("password")
        self.assertLessEqual(result["score"], 20)
        self.assertIn(result["strength"], ("Very Weak", "Weak"))

    def test_common_password_flagged_in_issues(self) -> None:
        """Common password should be flagged in the issues list."""
        result = analyze_password("123456")
        self.assertTrue(any("common" in issue.lower() for issue in result["issues"]))

    def test_strong_password_scores_high(self) -> None:
        """A long, varied, random password should score well."""
        result = analyze_password("Xk9$mPq2#vL5nR8!")
        self.assertGreaterEqual(result["score"], 70)
        self.assertIn(result["strength"], ("Strong", "Very Strong"))

    def test_short_password_flagged(self) -> None:
        """Short password should generate a length issue."""
        result = analyze_password("Ab1!")
        self.assertTrue(any("short" in issue.lower() for issue in result["issues"]))

    def test_result_contains_all_keys(self) -> None:
        """analyze_password() should return all expected keys."""
        result = analyze_password("TestPass123!")
        expected_keys = {
            "score",
            "strength",
            "entropy",
            "length",
            "char_types",
            "issues",
            "suggestions",
        }
        self.assertTrue(expected_keys.issubset(result.keys()))

    def test_score_within_bounds(self) -> None:
        """Score should always be between 0 and 100."""
        for pw in ["a", "password", "Xk9$mPq2#vL5nR8!Zz3@", "1111111111"]:
            result = analyze_password(pw)
            self.assertGreaterEqual(result["score"], 0)
            self.assertLessEqual(result["score"], 100)

    def test_sequential_password_gets_penalty(self) -> None:
        """Password with sequential chars should score lower than expected."""
        result = analyze_password("Abcdefgh123!")
        self.assertTrue(any("sequential" in issue.lower() for issue in result["issues"]))

    def test_no_issues_for_perfect_password(self) -> None:
        """A truly strong random password should have minimal/no issues."""
        result = analyze_password("Zq7#wK2$pL9@vN4!")
        self.assertFalse(any("too short" in issue.lower() for issue in result["issues"]))


class TestPasswordGenerator(unittest.TestCase):
    def test_generates_correct_length(self) -> None:
        """Generated password should match requested length."""
        pw = generate_password(length=20)
        self.assertEqual(len(pw), 20)

    def test_default_length_is_16(self) -> None:
        """Default password length should be 16."""
        pw = generate_password()
        self.assertEqual(len(pw), 16)

    def test_too_short_length_raises(self) -> None:
        """Length less than 4 should raise ValueError."""
        with self.assertRaisesRegex(ValueError, "at least 4"):
            generate_password(length=2)

    def test_no_character_type_raises(self) -> None:
        """Disabling all character types should raise ValueError."""
        with self.assertRaisesRegex(ValueError, "At least one"):
            generate_password(
                use_uppercase=False,
                use_lowercase=False,
                use_digits=False,
                use_symbols=False,
            )

    def test_only_digits_password(self) -> None:
        """Password generated with only digits should contain only digits."""
        pw = generate_password(
            length=10,
            use_uppercase=False,
            use_lowercase=False,
            use_digits=True,
            use_symbols=False,
        )
        self.assertTrue(pw.isdigit())

    def test_passwords_are_different(self) -> None:
        """Two generated passwords should (almost certainly) differ."""
        pw1 = generate_password(length=16)
        pw2 = generate_password(length=16)
        self.assertNotEqual(pw1, pw2)

    def test_contains_required_types_when_long_enough(self) -> None:
        """A sufficiently long password should contain all enabled types."""
        pw = generate_password(
            length=20,
            use_uppercase=True,
            use_lowercase=True,
            use_digits=True,
            use_symbols=True,
        )
        self.assertTrue(any(c.isupper() for c in pw))
        self.assertTrue(any(c.islower() for c in pw))
        self.assertTrue(any(c.isdigit() for c in pw))

    def test_exclude_ambiguous_removes_confusing_chars(self) -> None:
        """With exclude_ambiguous=True, '0', 'O', '1', 'l', 'I' should not appear."""
        for _ in range(5):
            pw = generate_password(length=30, exclude_ambiguous=True)
            for ch in "0O1lI":
                self.assertNotIn(ch, pw)


class TestPassphraseGenerator(unittest.TestCase):
    def test_generates_correct_word_count(self) -> None:
        """Passphrase should contain the requested number of words."""
        phrase = generate_memorable_password(num_words=5, separator="-")
        word_part = phrase.rstrip("0123456789")
        words = word_part.split("-")
        self.assertEqual(len(words), 5)

    def test_too_few_words_raises(self) -> None:
        """Less than 3 words should raise ValueError."""
        with self.assertRaisesRegex(ValueError, "at least 3"):
            generate_memorable_password(num_words=2)

    def test_custom_separator(self) -> None:
        """Custom separator should be used between words."""
        phrase = generate_memorable_password(num_words=3, separator="_")
        self.assertIn("_", phrase)

    def test_passphrase_ends_with_number(self) -> None:
        """Passphrase should end with a numeric digit."""
        phrase = generate_memorable_password(num_words=4)
        self.assertTrue(phrase[-1].isdigit())

    def test_passphrases_are_different(self) -> None:
        """Two generated passphrases should very likely differ."""
        p1 = generate_memorable_password(num_words=4)
        p2 = generate_memorable_password(num_words=4)
        self.assertNotEqual(p1, p2)


if __name__ == "__main__":
    unittest.main()
