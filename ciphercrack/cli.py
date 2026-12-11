"""Command-line interface.

    python -m ciphercrack crack samples/radio_intercept.txt samples/redteam_memo.txt -o report.html
    python -m ciphercrack encrypt vigenere SECRET "attack at dawn"
"""

import argparse
import glob
import json
import sys
from pathlib import Path

from . import __version__
from .ciphers import caesar_encrypt, vigenere_encrypt, xor_bytes
from .crackers import CRACKERS, crack
from .report import render_html

COLORS = {"green": "\033[32m", "amber": "\033[33m", "red": "\033[31m", "bold": "\033[1m",
          "dim": "\033[2m", "reset": "\033[0m"}
# ASCII names for the terminal (Windows consoles may not render accents)
CIPHER_NAMES = {"caesar": "Caesar", "vigenere": "Vigenere", "xor": "Single-byte XOR"}
CONFIDENCE_COLOR = {"high": "green", "medium": "amber", "low": "red"}


def paint(text: str, color: str, enabled: bool) -> str:
    return f"{COLORS[color]}{text}{COLORS['reset']}" if enabled else text


def expand_paths(patterns: list[str]) -> list[Path]:
    """Expand wildcards ourselves: PowerShell and cmd do not do it for us."""
    paths = []
    for pattern in patterns:
        matches = sorted(glob.glob(pattern)) or [pattern]
        paths.extend(Path(m) for m in matches)
    return paths


def cmd_crack(args) -> int:
    color = not args.no_color and sys.stdout.isatty()
    print(paint(f"CipherCrack {__version__} - frequency analysis", "bold", color) + "\n")
    results = []
    for path in expand_paths(args.files):
        try:
            text = path.read_text(encoding="utf-8")
            result = crack(text, path.name, args.cipher)
        except (OSError, ValueError) as error:
            print(paint(f"[!] {path}: {error}", "red", color))
            continue
        results.append(result)
        conf = paint(result.confidence.upper(), CONFIDENCE_COLOR[result.confidence], color)
        print(f"[+] {path.name:<24} {CIPHER_NAMES[result.cipher]:<16} "
              f"key={paint(result.key, 'green', color):<12} confidence={conf} "
              f"({result.word_hits:.0%} English words)")
        print(paint(f"    why : {result.reason}", "dim", color))
        for flag in result.flags:
            print(f"    flag: {paint(flag, 'green', color)}")
        preview = " ".join(result.plaintext.split())[:90]
        print(f"    text: {preview}...\n")

    if not results:
        print("[!] nothing to crack")
        return 1
    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(render_html(results), encoding="utf-8")
        print(f"[+] HTML report written to {args.output}")
    if args.json:
        data = [{"source": r.source, "cipher": r.cipher, "key": r.key,
                 "confidence": r.confidence, "english_words": round(r.word_hits, 3),
                 "flags": r.flags, "plaintext": r.plaintext} for r in results]
        Path(args.json).write_text(json.dumps(data, indent=2), encoding="utf-8")
        print(f"[+] JSON results written to {args.json}")
    return 0


def cmd_encrypt(args) -> int:
    """Handy to create your own challenges."""
    if args.cipher == "caesar":
        print(caesar_encrypt(args.text, int(args.key)))
    elif args.cipher == "vigenere":
        print(vigenere_encrypt(args.text, args.key))
    else:
        print(xor_bytes(args.text.encode("utf-8"), int(args.key, 0)).hex())
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ciphercrack",
        description="Break Caesar, Vigenere and single-byte XOR ciphers with frequency analysis.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_crack = sub.add_parser("crack", help="recover the key and plaintext of ciphertext files")
    p_crack.add_argument("files", nargs="+", help="ciphertext files (hex for XOR); wildcards ok")
    p_crack.add_argument("-c", "--cipher", choices=["auto", *CRACKERS], default="auto",
                         help="force a cipher instead of detecting it (default: auto)")
    p_crack.add_argument("-o", "--output", help="write an HTML report to this file")
    p_crack.add_argument("-j", "--json", help="write the results as JSON to this file")
    p_crack.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    p_crack.set_defaults(func=cmd_crack)

    p_enc = sub.add_parser("encrypt", help="encrypt a text to build your own challenge")
    p_enc.add_argument("cipher", choices=list(CRACKERS))
    p_enc.add_argument("key", help="shift (caesar), keyword (vigenere) or byte like 0x5a (xor)")
    p_enc.add_argument("text")
    p_enc.set_defaults(func=cmd_encrypt)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)
