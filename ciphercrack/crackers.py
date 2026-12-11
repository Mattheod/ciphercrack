"""Breaking the ciphers without the key, using only statistics.

Every cracker returns a CrackResult: the cipher, the recovered key, the plaintext
and the numbers behind the decision (used for the charts of the HTML report).
"""

import re
from dataclasses import dataclass, field

from . import analysis
from .ciphers import caesar_decrypt, vigenere_decrypt, xor_bytes

# Average column IC above which we consider the columns "English-like" (English ~0.066).
IC_THRESHOLD = 0.058
HEX_PATTERN = re.compile(r"(?:[0-9a-fA-F]{2})+")


@dataclass
class CrackResult:
    source: str          # file name (or "<text>")
    cipher: str          # "caesar", "vigenere" or "xor"
    key: str             # human-readable key: "7", "BLUETEAM", "0x5a"
    ciphertext: str
    plaintext: str
    word_hits: float     # share of common English words in the plaintext (0-1)
    flags: list[str] = field(default_factory=list)
    reason: str = ""     # why this cipher was chosen (auto mode)
    chart: dict = field(default_factory=dict)  # data for the "how it was cracked" chart

    @property
    def confidence(self) -> str:
        # A CTF flag inside readable text is strong evidence the key is right.
        if self.word_hits >= 0.35 or (self.flags and self.word_hits >= 0.15):
            return "high"
        if self.word_hits >= 0.15:
            return "medium"
        return "low"


def _finish(source, cipher, key, ciphertext, plaintext, chart, reason=""):
    return CrackResult(
        source=source,
        cipher=cipher,
        key=key,
        ciphertext=ciphertext,
        plaintext=plaintext,
        word_hits=analysis.word_hit_ratio(plaintext),
        flags=analysis.find_flags(plaintext),
        reason=reason,
        chart=chart,
    )


def crack_caesar(text: str, source: str = "<text>") -> CrackResult:
    """Try the 26 shifts and keep the one whose letters look most like English."""
    scores = [analysis.chi_squared(caesar_decrypt(text, s)) for s in range(26)]
    best = min(range(26), key=lambda s: scores[s])
    chart = {"type": "caesar", "values": scores, "best": best}
    return _finish(source, "caesar", str(best), text, caesar_decrypt(text, best), chart)


def guess_key_length(letters: str, max_len: int = 16) -> tuple[int, list[float]]:
    """Friedman's method: split the text into columns for each candidate key length.

    With the right length, each column was encrypted by ONE Caesar shift, so its
    index of coincidence climbs back to the English value (~0.066).
    Returns the guessed length and the average IC for lengths 1..max_len.
    """
    max_len = max(1, min(max_len, len(letters) // 4))
    averages = []
    for length in range(1, max_len + 1):
        columns = [letters[i::length] for i in range(length)]
        averages.append(sum(analysis.index_of_coincidence(c) for c in columns) / length)
    # Multiples of the real length score high too, so take the SMALLEST length whose
    # columns look like English. If none does (short text), fall back to the best score.
    for length, ic in enumerate(averages, start=1):
        if ic >= IC_THRESHOLD:
            return length, averages
    return averages.index(max(averages)) + 1, averages


def crack_vigenere(text: str, source: str = "<text>", max_key_len: int = 16) -> CrackResult:
    """Find the key length, then crack each column as an independent Caesar cipher."""
    letters = analysis.letters_only(text)
    if len(letters) < 20:
        raise ValueError("text too short to crack a Vigenere cipher (need 20+ letters)")
    length, ics = guess_key_length(letters, max_key_len)
    key = ""
    for i in range(length):
        column = letters[i::length]
        shift = min(range(26), key=lambda s: analysis.chi_squared(caesar_decrypt(column, s)))
        key += chr(ord("A") + shift)
    chart = {"type": "vigenere", "values": ics, "best": length - 1}
    return _finish(source, "vigenere", key, text, vigenere_decrypt(text, key), chart)


def crack_xor(hex_text: str, source: str = "<text>") -> CrackResult:
    """Try all 256 single-byte keys and keep the most English-looking output."""
    data = bytes.fromhex("".join(hex_text.split()))
    scores = [analysis.english_score_bytes(xor_bytes(data, k)) for k in range(256)]
    best = max(range(256), key=lambda k: scores[k])
    plaintext = xor_bytes(data, best).decode("latin-1")
    chart = {"type": "xor", "values": scores, "best": best}
    return _finish(source, "xor", f"0x{best:02x}", hex_text, plaintext, chart)


def detect_cipher(text: str) -> tuple[str, str]:
    """Guess which cipher was used. Returns (cipher, explanation)."""
    compact = "".join(text.split())
    if compact and HEX_PATTERN.fullmatch(compact):
        return "xor", "input is pure hexadecimal: binary data, so XOR is the likely cipher"
    ic = analysis.index_of_coincidence(text)
    if ic >= 0.055:
        return "caesar", (
            f"index of coincidence {ic:.3f} is close to English ({analysis.IC_ENGLISH}): "
            "letters were only renamed, so a single shift (Caesar) is likely"
        )
    return "vigenere", (
        f"index of coincidence {ic:.3f} is close to random ({analysis.IC_RANDOM:.3f}): "
        "frequencies were flattened, so a polyalphabetic cipher (Vigenere) is likely"
    )


CRACKERS = {"caesar": crack_caesar, "vigenere": crack_vigenere, "xor": crack_xor}


def crack(text: str, source: str = "<text>", cipher: str = "auto") -> CrackResult:
    """Crack `text`. With cipher="auto" the cipher is detected first."""
    reason = "cipher chosen by the user"
    if cipher == "auto":
        cipher, reason = detect_cipher(text)
    result = CRACKERS[cipher](text.strip(), source)
    result.reason = reason
    return result
