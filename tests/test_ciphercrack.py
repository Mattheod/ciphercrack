"""Unit tests: python -m unittest discover -s tests -v"""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ciphercrack import analysis, cli  # noqa: E402
from ciphercrack.ciphers import (  # noqa: E402
    caesar_decrypt, caesar_encrypt, vigenere_decrypt, vigenere_encrypt, xor_bytes)
from ciphercrack.crackers import (  # noqa: E402
    crack, crack_caesar, crack_vigenere, crack_xor, detect_cipher, guess_key_length)
from ciphercrack.report import render_html  # noqa: E402

SAMPLES = ROOT / "samples"
TEXT = (
    "The analyst opened the packet capture and noticed that the attacker had used the same "
    "password on every server. After a short investigation the team found the backdoor, "
    "removed it from the network and wrote a report explaining how the intrusion started and "
    "which accounts had to be reset before the systems could return to normal operations."
)
LONG_TEXT = TEXT + (
    " Later that week the manager asked for a lessons learned meeting. Everybody agreed that "
    "multi factor authentication would have stopped the attack, and that the alert raised by "
    "the monitoring tool on Monday morning should have been investigated much sooner."
)


def read(name: str) -> str:
    return (SAMPLES / name).read_text(encoding="utf-8")


class CipherTests(unittest.TestCase):
    def test_caesar_round_trip_keeps_case_and_punctuation(self):
        self.assertEqual(caesar_encrypt("Hello, World!", 3), "Khoor, Zruog!")
        self.assertEqual(caesar_decrypt(caesar_encrypt(TEXT, 11), 11), TEXT)

    def test_vigenere_known_vector(self):
        self.assertEqual(vigenere_encrypt("ATTACKATDAWN", "LEMON"), "LXFOPVEFRNHR")
        self.assertEqual(vigenere_decrypt(vigenere_encrypt(TEXT, "Kasiski"), "Kasiski"), TEXT)

    def test_vigenere_rejects_key_without_letters(self):
        with self.assertRaises(ValueError):
            vigenere_encrypt("abc", "123")

    def test_xor_is_its_own_inverse(self):
        data = b"beacon=203.0.113.77"
        self.assertEqual(xor_bytes(xor_bytes(data, 0x42), 0x42), data)
        with self.assertRaises(ValueError):
            xor_bytes(data, 256)


class AnalysisTests(unittest.TestCase):
    def test_index_of_coincidence(self):
        self.assertGreater(analysis.index_of_coincidence(TEXT), 0.055)
        self.assertLess(analysis.index_of_coincidence(vigenere_encrypt(TEXT, "BLUETEAM")), 0.05)
        self.assertEqual(analysis.index_of_coincidence("A"), 0.0)

    def test_chi_squared_prefers_english(self):
        self.assertLess(analysis.chi_squared(TEXT), analysis.chi_squared(caesar_encrypt(TEXT, 5)))
        self.assertEqual(analysis.chi_squared("1234"), float("inf"))

    def test_english_score_bytes_penalises_binary(self):
        self.assertGreater(analysis.english_score_bytes(b"the server"),
                           analysis.english_score_bytes(bytes(range(10))))

    def test_find_flags(self):
        self.assertEqual(analysis.find_flags("x FLAG{abc_123} y ctf{z}"), ["FLAG{abc_123}", "ctf{z}"])


class CrackerTests(unittest.TestCase):
    def test_crack_caesar_every_shift(self):
        for shift in range(26):
            self.assertEqual(crack_caesar(caesar_encrypt(TEXT, shift)).key, str(shift))

    def test_crack_vigenere_various_keys(self):
        for key in ("KEY", "CIPHER", "BLUETEAM"):
            result = crack_vigenere(vigenere_encrypt(LONG_TEXT, key))
            self.assertEqual(result.key, key)
            self.assertEqual(result.plaintext, LONG_TEXT)

    def test_guess_key_length_picks_smallest_not_multiple(self):
        letters = analysis.letters_only(vigenere_encrypt(LONG_TEXT, "CAT"))
        self.assertEqual(guess_key_length(letters)[0], 3)

    def test_crack_vigenere_needs_enough_text(self):
        with self.assertRaises(ValueError):
            crack_vigenere("short")

    def test_crack_xor(self):
        hex_text = xor_bytes(TEXT.encode(), 0xA7).hex()
        result = crack_xor(hex_text)
        self.assertEqual((result.key, result.plaintext), ("0xa7", TEXT))

    def test_detect_cipher(self):
        self.assertEqual(detect_cipher("4a6f 1b2c")[0], "xor")
        self.assertEqual(detect_cipher(caesar_encrypt(TEXT, 4))[0], "caesar")
        self.assertEqual(detect_cipher(vigenere_encrypt(TEXT, "SECRET"))[0], "vigenere")

    def test_samples_are_cracked_with_flags(self):
        expected = {
            "radio_intercept.txt": ("caesar", "7", "FLAG{caesar_is_just_a_rotation}"),
            "redteam_memo.txt": ("vigenere", "BLUETEAM", "FLAG{friedman_found_the_key_length}"),
            "implant_config.hex": ("xor", "0x5a", "FLAG{single_byte_xor_never_hides_anything}"),
        }
        for name, (cipher, key, flag) in expected.items():
            result = crack(read(name), name)
            self.assertEqual((result.cipher, result.key), (cipher, key), name)
            self.assertIn(flag, result.flags)
            self.assertNotEqual(result.confidence, "low")


class OutputTests(unittest.TestCase):
    def test_html_report_is_self_contained(self):
        page = render_html([crack(read("redteam_memo.txt"), "memo.txt")])
        self.assertIn("BLUETEAM", page)
        self.assertIn("<mark>FLAG{friedman_found_the_key_length}</mark>", page)
        self.assertNotIn("<script", page)
        self.assertNotIn("http://", page)

    def test_html_escapes_plaintext(self):
        hostile = caesar_encrypt("<script>alert(1)</script> " + TEXT, 3)
        page = render_html([crack(hostile, "<b>x</b>.txt", "caesar")])
        self.assertNotIn("<script>alert", page)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;.txt", page)

    def test_cli_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            out, js = Path(tmp) / "r" / "report.html", Path(tmp) / "r.json"
            with redirect_stdout(io.StringIO()) as buffer:
                code = cli.main(["crack", str(SAMPLES / "*"), "-o", str(out), "-j", str(js),
                                 "--no-color"])
            self.assertEqual(code, 0)
            self.assertIn("key=BLUETEAM", buffer.getvalue())
            self.assertTrue(out.exists())
            self.assertEqual(len(json.loads(js.read_text(encoding="utf-8"))), 3)

    def test_cli_missing_file_returns_error(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["crack", "does-not-exist.txt"]), 1)

    def test_cli_encrypt(self):
        with redirect_stdout(io.StringIO()) as buffer:
            cli.main(["encrypt", "xor", "0x01", "AB"])
        self.assertEqual(buffer.getvalue().strip(), "4043")


if __name__ == "__main__":
    unittest.main()
