"""Statistics that let us recognise English text without knowing the key.

Two classic tools from cryptanalysis:
- the chi-squared test compares letter counts with the frequencies of English;
- the index of coincidence (IC) says how "uneven" the letter distribution is.
  English text has IC ~ 0.066, random letters ~ 0.038. A Caesar cipher keeps the
  IC of English (it only renames letters); a Vigenere cipher flattens it.
"""

import re

# Relative frequency (%) of each letter in English text, A to Z.
ENGLISH_FREQ = [
    8.167, 1.492, 2.782, 4.253, 12.702, 2.228, 2.015, 6.094, 6.966, 0.153, 0.772, 4.025, 2.406,
    6.749, 7.507, 1.929, 0.095, 5.987, 6.327, 9.056, 2.758, 0.978, 2.360, 0.150, 1.974, 0.074,
]

IC_ENGLISH = 0.066
IC_RANDOM = 1 / 26  # ~0.038

# The most common English words: used to measure how readable a candidate is.
COMMON_WORDS = set(
    """the of and to a in is it you that he was for on are with as i his they be at one have
    this from or had by not but what all were we when your can said there use an each which she
    do how their if will up other about out many then them these so some her would make like him
    into time has look two more write go see number no way could people my than first been call
    who its now find long down day did get come made may part our over new after any only us
    must should every before using also used data user system server file password key
    network security attack account access team report""".split()
)

FLAG_PATTERN = re.compile(r"[A-Za-z0-9_]{2,10}\{[^{}\s]{1,80}\}")


def letters_only(text: str) -> str:
    """Keep only A-Z letters, in upper case."""
    return "".join(c for c in text.upper() if "A" <= c <= "Z")


def letter_counts(text: str) -> list[int]:
    counts = [0] * 26
    for c in letters_only(text):
        counts[ord(c) - ord("A")] += 1
    return counts


def letter_frequencies(text: str) -> list[float]:
    """Frequency (%) of each letter A-Z in the text."""
    counts = letter_counts(text)
    total = sum(counts) or 1
    return [100 * n / total for n in counts]


def chi_squared(text: str) -> float:
    """How far the letters of `text` are from English. Lower means more English-like."""
    counts = letter_counts(text)
    total = sum(counts)
    if total == 0:
        return float("inf")
    score = 0.0
    for observed, percent in zip(counts, ENGLISH_FREQ):
        expected = total * percent / 100
        score += (observed - expected) ** 2 / expected
    return score


def index_of_coincidence(text: str) -> float:
    """Probability that two letters picked at random from the text are the same."""
    counts = letter_counts(text)
    total = sum(counts)
    if total < 2:
        return 0.0
    return sum(n * (n - 1) for n in counts) / (total * (total - 1))


def english_score_bytes(data: bytes) -> float:
    """Score raw bytes (for XOR): high for printable English, very low for binary garbage."""
    if not data:
        return 0.0
    score = 0.0
    for b in data:
        if b == 32:  # space is the most common character in English
            score += 13.0
        elif 65 <= b <= 90 or 97 <= b <= 122:
            score += ENGLISH_FREQ[(b | 0x20) - 97]
        elif 33 <= b <= 126 or b in (9, 10, 13):
            score += 0.5  # digits and punctuation: allowed but not very English
        else:
            score -= 30.0  # control or non-ASCII byte: almost certainly the wrong key
    return score / len(data)


def word_hit_ratio(text: str) -> float:
    """Share (0-1) of the words of `text` that are common English words."""
    words = re.findall(r"[a-z]+", text.lower())
    if not words:
        return 0.0
    return sum(w in COMMON_WORDS for w in words) / len(words)


def find_flags(text: str) -> list[str]:
    """Find CTF-style flags such as FLAG{...} in a recovered plaintext."""
    return FLAG_PATTERN.findall(text)
