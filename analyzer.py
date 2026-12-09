"""Password strength analyzer using entropy math, pattern detection, and heuristics."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Final

from src.models import (
    AnalysisResult,
    CharacterBreakdown,
    COMMON_BASE_SCORE_CAP,
    COMMON_PASSWORD_SCORE_CAP,
    DIGITS_POOL_SIZE,
    ENTROPY_SCORE_DIVISOR,
    LOWERCASE_POOL_SIZE,
    MAX_ANALYZE_LENGTH,
    MAX_ENTROPY_SCORE,
    MAX_LENGTH_SCORE,
    MEDIUM_LENGTH_SCORE,
    MIN_RECOMMENDED_LENGTH,
    REPEATED_PATTERN_PENALTY,
    REPEATED_PENALTY,
    SEQUENTIAL_PENALTY,
    STRONG_LENGTH_THRESHOLD,
    SYMBOLS_POOL_SIZE,
    StrengthLabel,
    UPPERCASE_POOL_SIZE,
    VARIETY_POINTS_PER_CLASS,
)
from src.wordlists import (
    COMMON_PASSWORDS,
    LEETSPEAK_TABLE,
    SEQUENTIAL_CHUNKS,
    SEQUENTIAL_WINDOW_SIZE,
)

# Conservative offline GPU brute-force rate: 10 billion guesses / second.
_OFFLINE_GUESSES_PER_SECOND: Final[float] = 1e10

# Precompiled C-level regex patterns for fast, zero-recompilation matching.
_REPEATED_CHAR_RE: Final[re.Pattern[str]] = re.compile(r"(.)\1{2}")
_REPEATED_PATTERN_RE: Final[re.Pattern[str]] = re.compile(r"(.{2,4})\1{2}")
_STRIP_EDGE_CHARS: Final[str] = "0123456789!@#$%^&*()_+-=[]{}|;:,.<>?/~` "

_TIME_UNITS: Final[tuple[tuple[float, str], ...]] = (
    (1.0, "Instantly"),
    (60.0, "seconds"),
    (3600.0, "minutes"),
    (86400.0, "hours"),
    (86400.0 * 30.0, "days"),
    (86400.0 * 365.25, "months"),
    (86400.0 * 365.25 * 100.0, "years"),
)


def _validate_password_input(password: str, *, allow_empty: bool = False) -> None:
    """Validate password type and DoS-safe length bounds."""
    if not isinstance(password, str):
        raise TypeError("Password must be a string.")
    if not allow_empty and not password:
        raise ValueError("Password cannot be empty.")
    if len(password) > MAX_ANALYZE_LENGTH:
        raise ValueError(
            f"Password length exceeds maximum supported limit of {MAX_ANALYZE_LENGTH} characters."
        )


def _classify_counts(counts: Counter[str]) -> CharacterBreakdown:
    """Classify character types over unique characters (O(U) where U <= 94 typically)."""
    has_lower = False
    has_upper = False
    has_digit = False
    has_symbol = False

    for ch in counts:
        if "a" <= ch <= "z":
            has_lower = True
        elif "A" <= ch <= "Z":
            has_upper = True
        elif "0" <= ch <= "9":
            has_digit = True
        else:
            has_symbol = True
        if has_lower and has_upper and has_digit and has_symbol:
            break

    return {
        "lowercase": has_lower,
        "uppercase": has_upper,
        "digits": has_digit,
        "symbols": has_symbol,
    }


def _pool_size_from_breakdown(char_types: CharacterBreakdown) -> int:
    """Calculate total character pool size from detected character classes."""
    pool_size = 0
    if char_types["lowercase"]:
        pool_size += LOWERCASE_POOL_SIZE
    if char_types["uppercase"]:
        pool_size += UPPERCASE_POOL_SIZE
    if char_types["digits"]:
        pool_size += DIGITS_POOL_SIZE
    if char_types["symbols"]:
        pool_size += SYMBOLS_POOL_SIZE
    return pool_size


def _shannon_from_counts(counts: Counter[str], length: int) -> float:
    """Compute total Shannon entropy in bits from precomputed character counts."""
    if length == 0 or len(counts) <= 1:
        return 0.0
    inv_len = 1.0 / length
    log2 = math.log2
    bits_per_char = -sum(
        (count * inv_len) * log2(count * inv_len) for count in counts.values()
    )
    return round(length * bits_per_char, 2)


def _has_sequential_lower(lower: str) -> bool:
    """Check pre-lowercased string for 4+ forward or reverse sequential chars."""
    if len(lower) < SEQUENTIAL_WINDOW_SIZE:
        return False
    chunks = SEQUENTIAL_CHUNKS
    limit = len(lower) - SEQUENTIAL_WINDOW_SIZE + 1
    for idx in range(limit):
        if lower[idx : idx + SEQUENTIAL_WINDOW_SIZE] in chunks:
            return True
    return False


def _is_common_lower(lower: str) -> tuple[bool, bool]:
    """Check pre-lowercased string against common passwords, leetspeak, and base words."""
    if not lower:
        return False, False
    if lower in COMMON_PASSWORDS:
        return True, False

    normalized = lower.translate(LEETSPEAK_TABLE)
    if normalized in COMMON_PASSWORDS:
        return True, False

    stripped = lower.strip(_STRIP_EDGE_CHARS)
    if len(stripped) >= 4:
        if (
            stripped in COMMON_PASSWORDS
            or stripped.translate(LEETSPEAK_TABLE) in COMMON_PASSWORDS
        ):
            return False, True

    return False, False


def calculate_entropy(password: str) -> float:
    """Calculate pool-based combinatorial entropy in bits: length * log2(pool_size)."""
    _validate_password_input(password, allow_empty=True)
    if not password:
        return 0.0

    char_types = _classify_counts(Counter(password))
    pool_size = _pool_size_from_breakdown(char_types)
    if pool_size == 0:
        return 0.0

    return round(len(password) * math.log2(pool_size), 2)


def calculate_shannon_entropy(password: str) -> float:
    """Calculate true information-theoretic Shannon entropy in total bits."""
    _validate_password_input(password, allow_empty=True)
    if not password:
        return 0.0
    return _shannon_from_counts(Counter(password), len(password))


def has_sequential_chars(password: str) -> bool:
    """Return True if password contains 4+ forward or reverse sequential chars."""
    _validate_password_input(password, allow_empty=True)
    return _has_sequential_lower(password.lower())


def has_repeated_chars(password: str) -> bool:
    """Return True if password contains 3+ identical consecutive characters."""
    _validate_password_input(password, allow_empty=True)
    if len(password) < 3:
        return False
    return _REPEATED_CHAR_RE.search(password) is not None


def has_repeated_pattern(password: str) -> bool:
    """Return True if password contains a 2..4-char substring repeated 3+ times."""
    _validate_password_input(password, allow_empty=True)
    if len(password) < 6:
        return False
    return _REPEATED_PATTERN_RE.search(password) is not None


def is_common_password(password: str) -> tuple[bool, bool]:
    """Check whether password is a common password or a simple variant of one.

    Returns:
        Tuple of ``(exact_or_leet_match, base_word_match)``.
    """
    _validate_password_input(password, allow_empty=True)
    return _is_common_lower(password.lower())


def estimate_crack_time(
    entropy_bits: float,
    *,
    shannon_entropy: float | None = None,
    is_common: bool = False,
) -> str:
    """Estimate human-readable offline brute-force crack time at 10B guesses/sec."""
    if is_common:
        return "Instantly (common password)"
    if entropy_bits <= 0.0 or (shannon_entropy is not None and shannon_entropy <= 0.0):
        return "Instantly"

    if entropy_bits >= 100.0:
        return "Centuries+"

    seconds = (2.0**entropy_bits) / _OFFLINE_GUESSES_PER_SECOND
    if seconds < 1.0:
        return "Instantly"

    prev_divisor = 1.0
    for threshold, unit in _TIME_UNITS[1:]:
        if seconds < threshold:
            value = max(1, int(round(seconds / prev_divisor)))
            singular = unit[:-1] if value == 1 and unit.endswith("s") else unit
            return f"~{value} {singular}"
        prev_divisor = threshold

    return "Centuries+"


def get_character_breakdown(password: str) -> CharacterBreakdown:
    """Return boolean flags indicating which character types appear in password."""
    _validate_password_input(password, allow_empty=True)
    return _classify_counts(Counter(password))


def _score_length(length: int, issues: list[str], suggestions: list[str]) -> int:
    """Compute length contribution (0-30 points) and record feedback."""
    if length < MIN_RECOMMENDED_LENGTH:
        issues.append("Password is too short (less than 8 characters).")
        suggestions.append("Use at least 12 characters for better security.")
        return length * 2
    if length < STRONG_LENGTH_THRESHOLD:
        suggestions.append("Consider using 12+ characters for extra strength.")
        return MEDIUM_LENGTH_SCORE
    return MAX_LENGTH_SCORE


def _score_character_variety(
    char_types: CharacterBreakdown,
    issues: list[str],
    suggestions: list[str],
) -> int:
    """Compute character variety contribution (0-40 points) and record feedback."""
    checks = (
        (
            char_types["uppercase"],
            "No uppercase letters found.",
            "Add at least one uppercase letter (A-Z).",
        ),
        (
            char_types["lowercase"],
            "No lowercase letters found.",
            "Add at least one lowercase letter (a-z).",
        ),
        (
            char_types["digits"],
            "No numbers found.",
            "Add at least one number (0-9).",
        ),
        (
            char_types["symbols"],
            "No special symbols found.",
            "Add symbols like !@#$%^&* for extra strength.",
        ),
    )
    score = 0
    for present, issue_msg, suggestion_msg in checks:
        if present:
            score += VARIETY_POINTS_PER_CLASS
        else:
            issues.append(issue_msg)
            suggestions.append(suggestion_msg)
    return score


def _apply_pattern_penalties(
    password: str,
    lower: str,
    score: int,
    *,
    exact_common: bool,
    base_common: bool,
    issues: list[str],
    suggestions: list[str],
) -> int:
    """Apply score penalties and caps for common passwords and weak patterns."""
    if exact_common:
        issues.append("This is a commonly used password — extremely easy to guess.")
        suggestions.append("Avoid common passwords. Use a unique, random combination.")
        score = min(score, COMMON_PASSWORD_SCORE_CAP)
    elif base_common:
        issues.append("Password is based on a commonly used word with trivial changes.")
        suggestions.append("Avoid building passwords around common words or years.")
        score = min(score, COMMON_BASE_SCORE_CAP)

    if _has_sequential_lower(lower):
        issues.append("Contains a sequential pattern (e.g. 'abcd', '1234', '4321').")
        suggestions.append("Avoid sequential characters from keyboard or alphabet.")
        score -= SEQUENTIAL_PENALTY

    if len(password) >= 3 and _REPEATED_CHAR_RE.search(password) is not None:
        issues.append("Contains repeated characters (e.g. 'aaa', '111').")
        suggestions.append("Avoid repeating the same character multiple times.")
        score -= REPEATED_PENALTY
    elif len(password) >= 6 and _REPEATED_PATTERN_RE.search(password) is not None:
        issues.append("Contains a repeated character pattern (e.g. 'ababab').")
        suggestions.append("Avoid repeating short patterns across your password.")
        score -= REPEATED_PATTERN_PENALTY

    return max(0, min(100, score))


def _classify_strength(score: int) -> StrengthLabel:
    """Map a numeric score (0-100) to a human-readable strength tier."""
    if score < 20:
        return "Very Weak"
    if score < 40:
        return "Weak"
    if score < 60:
        return "Moderate"
    if score < 80:
        return "Strong"
    return "Very Strong"


def analyze_password(password: str) -> AnalysisResult:
    """Run a full strength analysis on a password.

    Args:
        password: The password string to analyze (1..4096 characters).

    Returns:
        An :class:`AnalysisResult` dictionary with score, strength label,
        pool entropy, Shannon entropy, estimated crack time, character
        breakdown, detected issues, and actionable suggestions.

    Raises:
        TypeError: If ``password`` is not a ``str``.
        ValueError: If ``password`` is empty or exceeds ``MAX_ANALYZE_LENGTH``.
    """
    _validate_password_input(password, allow_empty=False)

    length = len(password)
    lower = password.lower()
    counts = Counter(password)
    char_types = _classify_counts(counts)
    pool_size = _pool_size_from_breakdown(char_types)
    entropy = round(length * math.log2(pool_size), 2) if pool_size else 0.0
    shannon_entropy = _shannon_from_counts(counts, length)
    exact_common, base_common = _is_common_lower(lower)

    issues: list[str] = []
    suggestions: list[str] = []

    score = 0
    score += _score_length(length, issues, suggestions)
    score += _score_character_variety(char_types, issues, suggestions)
    score += min(MAX_ENTROPY_SCORE, int(entropy / ENTROPY_SCORE_DIVISOR))

    score = _apply_pattern_penalties(
        password,
        lower,
        score,
        exact_common=exact_common,
        base_common=base_common,
        issues=issues,
        suggestions=suggestions,
    )

    strength = _classify_strength(score)
    crack_time = estimate_crack_time(
        entropy,
        shannon_entropy=shannon_entropy,
        is_common=exact_common or base_common,
    )

    if not issues:
        suggestions.append("Great password! No issues detected.")

    return {
        "score": score,
        "strength": strength,
        "entropy": entropy,
        "shannon_entropy": shannon_entropy,
        "crack_time_estimate": crack_time,
        "length": length,
        "char_types": char_types,
        "issues": issues,
        "suggestions": suggestions,
    }
