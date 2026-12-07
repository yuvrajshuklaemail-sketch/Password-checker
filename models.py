"""Domain models, type definitions, and shared constants for Password Checker."""

from __future__ import annotations

from typing import Final, Literal, TypedDict

StrengthLabel = Literal["Very Weak", "Weak", "Moderate", "Strong", "Very Strong"]


class CharacterBreakdown(TypedDict):
    """Flags indicating which character classes are present in a password."""

    lowercase: bool
    uppercase: bool
    digits: bool
    symbols: bool


class AnalysisResult(TypedDict):
    """Structured result returned by :func:`src.analyzer.analyze_password`."""

    score: int
    strength: StrengthLabel
    entropy: float
    shannon_entropy: float
    crack_time_estimate: str
    length: int
    char_types: CharacterBreakdown
    issues: list[str]
    suggestions: list[str]


# ── Input validation & DoS-protection bounds ──────────────────────────────
MAX_ANALYZE_LENGTH: Final[int] = 4096
MIN_PASSWORD_LENGTH: Final[int] = 4
DEFAULT_PASSWORD_LENGTH: Final[int] = 16
MAX_PASSWORD_LENGTH: Final[int] = 1024

MIN_PASSPHRASE_WORDS: Final[int] = 3
DEFAULT_PASSPHRASE_WORDS: Final[int] = 4
MAX_PASSPHRASE_WORDS: Final[int] = 32
DEFAULT_PASSPHRASE_SEPARATOR: Final[str] = "-"
MAX_SEPARATOR_LENGTH: Final[int] = 8

# ── Character pool sizes for combinatorial entropy ────────────────────────
LOWERCASE_POOL_SIZE: Final[int] = 26
UPPERCASE_POOL_SIZE: Final[int] = 26
DIGITS_POOL_SIZE: Final[int] = 10
SYMBOLS_POOL_SIZE: Final[int] = 32

# ── Scoring weights and thresholds ────────────────────────────────────────
MIN_RECOMMENDED_LENGTH: Final[int] = 8
STRONG_LENGTH_THRESHOLD: Final[int] = 12
MAX_LENGTH_SCORE: Final[int] = 30
MEDIUM_LENGTH_SCORE: Final[int] = 20
VARIETY_POINTS_PER_CLASS: Final[int] = 10
MAX_ENTROPY_SCORE: Final[int] = 30
ENTROPY_SCORE_DIVISOR: Final[float] = 4.0

COMMON_PASSWORD_SCORE_CAP: Final[int] = 10
COMMON_BASE_SCORE_CAP: Final[int] = 20
SEQUENTIAL_PENALTY: Final[int] = 15
REPEATED_PENALTY: Final[int] = 10
REPEATED_PATTERN_PENALTY: Final[int] = 10

# ── Generator symbol & ambiguity definitions ──────────────────────────────
SAFE_SYMBOLS: Final[str] = "!@#$%^&*()_+-=[]{}|;:,.<>?"
AMBIGUOUS_CHARS: Final[frozenset[str]] = frozenset("0O1lI")
