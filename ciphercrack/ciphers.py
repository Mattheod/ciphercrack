"""The three classic ciphers CipherCrack knows how to break.

Each cipher is a couple of small functions so the maths stays easy to follow:
- Caesar: every letter is shifted by the same amount (A->D with shift 3).
- Vigenere: the shift changes with each letter, following a keyword.
- XOR: every byte is XOR-ed with one secret byte (very common in malware).
"""

ALPHABET_SIZE = 26


def shift_letter(char: str, shift: int) -> str:
    """Shift one letter by `shift` positions, keeping its case. Other characters are untouched."""
    if "a" <= char <= "z":
        base = ord("a")
    elif "A" <= char <= "Z":
        base = ord("A")
    else:
        return char
    return chr((ord(char) - base + shift) % ALPHABET_SIZE + base)


def caesar_encrypt(text: str, shift: int) -> str:
    return "".join(shift_letter(c, shift) for c in text)


def caesar_decrypt(text: str, shift: int) -> str:
    return caesar_encrypt(text, -shift)


def _vigenere(text: str, key: str, direction: int) -> str:
    """Shared logic for Vigenere: direction is +1 to encrypt, -1 to decrypt."""
    shifts = [ord(k) - ord("A") for k in key.upper() if k.isalpha() and k.isascii()]
    if not shifts:
        raise ValueError("the Vigenere key must contain at least one letter")
    result = []
    position = 0  # the key only advances on letters, like the classic pen-and-paper method
    for char in text:
        if char.isascii() and char.isalpha():
            result.append(shift_letter(char, direction * shifts[position % len(shifts)]))
            position += 1
        else:
            result.append(char)
    return "".join(result)


def vigenere_encrypt(text: str, key: str) -> str:
    return _vigenere(text, key, +1)


def vigenere_decrypt(text: str, key: str) -> str:
    return _vigenere(text, key, -1)


def xor_bytes(data: bytes, key: int) -> bytes:
    """XOR every byte with a single-byte key. Encrypting and decrypting are the same operation."""
    if not 0 <= key <= 255:
        raise ValueError("the XOR key must be a single byte (0-255)")
    return bytes(b ^ key for b in data)
