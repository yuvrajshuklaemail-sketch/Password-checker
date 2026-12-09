"""Cryptographically secure random password and memorable passphrase generation."""

from __future__ import annotations

import secrets
import string
from typing import Final

from src.models import (
    AMBIGUOUS_CHARS,
    DEFAULT_PASSPHRASE_SEPARATOR,
    DEFAULT_PASSPHRASE_WORDS,
    DEFAULT_PASSWORD_LENGTH,
    MAX_PASSPHRASE_WORDS,
    MAX_PASSWORD_LENGTH,
    MAX_SEPARATOR_LENGTH,
    MIN_PASSPHRASE_WORDS,
    MIN_PASSWORD_LENGTH,
    SAFE_SYMBOLS,
)
from src.wordlists import PASSPHRASE_WORDS

# Precomputed character sets to avoid per-call string replacement overhead.
_LOWER_ALL: Final[str] = string.ascii_lowercase
_LOWER_CLEAR: Final[str] = "".join(c for c in _LOWER_ALL if c not in AMBIGUOUS_CHARS)
_UPPER_ALL: Final[str] = string.ascii_uppercase
_UPPER_CLEAR: Final[str] = "".join(c for c in _UPPER_ALL if c not in AMBIGUOUS_CHARS)
_DIGITS_ALL: Final[str] = string.digits
_DIGITS_CLEAR: Final[str] = "".join(c for c in _DIGITS_ALL if c not in AMBIGUOUS_CHARS)


def _validate_separator(separator: object) -> str:
    """Validate passphrase separator string against length and control-char injection."""
    if not isinstance(separator, str):
        raise TypeError("Separator must be a string.")
    if len(separator) > MAX_SEPARATOR_LENGTH:
        raise ValueError(
            f"Separator length must not exceed {MAX_SEPARATOR_LENGTH} characters."
        )
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in separator):
        raise ValueError("Separator must not contain control characters.")
    return separator


def _secure_shuffle(items: list[str]) -> None:
    """Shuffle items in-place using CSPRNG Fisher-Yates."""
    randbelow = secrets.randbelow
    for idx in range(len(items) - 1, 0, -1):
        swap_idx = randbelow(idx + 1)
        items[idx], items[swap_idx] = items[swap_idx], items[idx]


def generate_password(
    length: int = DEFAULT_PASSWORD_LENGTH,
    use_uppercase: bool = True,
    use_lowercase: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    exclude_ambiguous: bool = False,
) -> str:
    """Generate a cryptographically secure random password.

    Guarantees at least one character from every enabled character class,
    then fills remaining positions uniformly from the combined pool and
    shuffles using a CSPRNG Fisher-Yates shuffle.

    Args:
        length: Desired password length (4..1024).
        use_uppercase: Include uppercase ASCII letters (A-Z).
        use_lowercase: Include lowercase ASCII letters (a-z).
        use_digits: Include ASCII digits (0-9).
        use_symbols: Include safe punctuation symbols.
        exclude_ambiguous: Exclude visually ambiguous characters (0, O, 1, l, I).

    Returns:
        A randomly generated password string of exact ``length``.

    Raises:
        TypeError: If ``length`` is not an integer.
        ValueError: If ``length`` is out of bounds or no character class is enabled.
    """
    if isinstance(length, bool) or not isinstance(length, int):
        raise TypeError("Password length must be an integer.")
    if length < MIN_PASSWORD_LENGTH:
        raise ValueError(
            f"Password length must be at least {MIN_PASSWORD_LENGTH} characters."
        )
    if length > MAX_PASSWORD_LENGTH:
        raise ValueError(
            f"Password length must not exceed {MAX_PASSWORD_LENGTH} characters."
        )

    selected_sets: list[str] = []
    if use_lowercase:
        selected_sets.append(_LOWER_CLEAR if exclude_ambiguous else _LOWER_ALL)
    if use_uppercase:
        selected_sets.append(_UPPER_CLEAR if exclude_ambiguous else _UPPER_ALL)
    if use_digits:
        selected_sets.append(_DIGITS_CLEAR if exclude_ambiguous else _DIGITS_ALL)
    if use_symbols:
        selected_sets.append(SAFE_SYMBOLS)

    if not selected_sets:
        raise ValueError("At least one character type must be selected.")

    choice = secrets.choice
    pool = "".join(selected_sets)
    password_chars = [choice(charset) for charset in selected_sets]
    remaining_length = length - len(password_chars)
    password_chars.extend(choice(pool) for _ in range(remaining_length))
    _secure_shuffle(password_chars)
    return "".join(password_chars)


def generate_memorable_password(
    num_words: int = DEFAULT_PASSPHRASE_WORDS,
    separator: str = DEFAULT_PASSPHRASE_SEPARATOR,
    *,
    unique_words: bool = True,
) -> str:
    """Generate an XKCD-936 style memorable passphrase using a 256-word list.

    Each word contributes 8.0 bits of cryptographic entropy, plus a 2-digit
    number suffix (~6.6 bits) for compatibility with numeric character rules.

    Args:
        num_words: Number of words to combine (3..32).
        separator: String placed between words (0..8 printable chars).
        unique_words: If True, sample distinct words without replacement.

    Returns:
        A passphrase string ending with a random number (0-99).

    Raises:
        TypeError: If ``num_words`` is not an integer or ``separator`` is not a str.
        ValueError: If ``num_words`` is out of bounds or ``separator`` is invalid.
    """
    if isinstance(num_words, bool) or not isinstance(num_words, int):
        raise TypeError("Number of words must be an integer.")
    if num_words < MIN_PASSPHRASE_WORDS:
        raise ValueError(
            f"Use at least {MIN_PASSPHRASE_WORDS} words for a secure passphrase."
        )
    if num_words > MAX_PASSPHRASE_WORDS:
        raise ValueError(
            f"Number of words must not exceed {MAX_PASSPHRASE_WORDS}."
        )

    clean_separator = _validate_separator(separator)
    choice = secrets.choice

    if unique_words and num_words <= len(PASSPHRASE_WORDS):
        seen: set[str] = set()
        chosen_words: list[str] = []
        while len(chosen_words) < num_words:
            word = choice(PASSPHRASE_WORDS)
            if word not in seen:
                seen.add(word)
                chosen_words.append(word)
    else:
        chosen_words = [choice(PASSPHRASE_WORDS) for _ in range(num_words)]

    random_number = secrets.randbelow(100)
    return clean_separator.join(chosen_words) + str(random_number)
