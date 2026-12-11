<div align="center">

# 🔓 CipherCrack

**Break Caesar, Vigenère and single-byte XOR ciphers with nothing but statistics.**

Give it an intercepted message, a CTF challenge or a hex blob carved from a memory dump. It
detects the cipher, recovers the key, finds the flag, and explains its reasoning with charts.

[![CI](https://github.com/mattheod/ciphercrack/actions/workflows/ci.yml/badge.svg)](https://github.com/mattheod/ciphercrack/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-zero-success)
![CTF](https://img.shields.io/badge/CTF-crypto-orange)
![License](https://img.shields.io/badge/license-MIT-blue)

**[▶ Live demo report](https://mattheod.github.io/ciphercrack/demo.html)**

<img src="docs/report.png" alt="CipherCrack HTML report" width="900">

</div>

---

## Why

Classic ciphers still show up everywhere: in CTF crypto challenges, in malware that hides its
configuration with a one-byte XOR, in "home-made encryption" found during audits. Brute force
works for Caesar, but **you can't try every Vigenère key**. Frequency analysis can find it in
milliseconds, and the method has been known since the 9th century.

CipherCrack is a small, readable implementation of that cryptanalysis: every step is a short,
commented function you can follow with a pen and paper.

## Features

| | |
|---|---|
| 🧭 **Auto-detection** | hex input → XOR; index of coincidence close to English → Caesar; flattened frequencies → Vigenère |
| 🔤 **Caesar** | tries the 26 shifts, keeps the lowest chi-squared distance to English |
| 🗝️ **Vigenère** | finds the key length with the **Friedman test** (index of coincidence), then cracks each column as a Caesar |
| 💾 **Single-byte XOR** | scores all 256 keys on how English and printable the output is |
| 🚩 **Flag finder** | highlights `FLAG{...}`-style flags in the recovered plaintext |
| 📊 **HTML report** | letter frequencies vs English, the "how it was cracked" chart, confidence score; no JavaScript, works offline |
| 🧪 **Challenge maker** | `encrypt` command to build your own exercises |
| 📦 **Zero dependencies** | Python standard library only, five short modules |

## Quick start

```bash
git clone https://github.com/mattheod/ciphercrack.git && cd ciphercrack
python -m ciphercrack crack samples/radio_intercept.txt samples/redteam_memo.txt samples/implant_config.hex -o report.html
```

```text
CipherCrack 1.0.0 - frequency analysis

[+] radio_intercept.txt      Caesar           key=7            confidence=HIGH (54% English words)
    why : index of coincidence 0.073 is close to English (0.066): letters were only renamed, so a single shift (Caesar) is likely
    flag: FLAG{caesar_is_just_a_rotation}
    text: Operations team, this is the night shift. At two in the morning the intrusion detection sy...

[+] redteam_memo.txt         Vigenere         key=BLUETEAM     confidence=HIGH (44% English words)
    why : index of coincidence 0.046 is close to random (0.038): frequencies were flattened, so a polyalphabetic cipher (Vigenere) is likely
    flag: FLAG{friedman_found_the_key_length}
    text: Memo to the security committee. The red team exercise finished on Friday and the results a...

[+] implant_config.hex       Single-byte XOR  key=0x5a         confidence=HIGH (24% English words)
    why : input is pure hexadecimal: binary data, so XOR is the likely cipher
    flag: FLAG{single_byte_xor_never_hides_anything}
    text: # implant configuration recovered from a memory dump beacon_interval=60 jitter=15 c2_prima...

[+] HTML report written to report.html
```

More options:

```bash
python -m ciphercrack crack "samples/*" -j results.json         # JSON output (wildcards work on Windows too)
python -m ciphercrack crack secret.txt --cipher vigenere         # skip detection
python -m ciphercrack encrypt vigenere LEMON "attack at dawn"    # make a challenge
python -m ciphercrack encrypt xor 0x42 "c2=203.0.113.9"          # -> hex
```

## How it works

1. **Is it Caesar or Vigenère?** The *index of coincidence* (IC) is the probability that two
   random letters of a text are equal. English sits around **0.066**, random letters around
   **0.038**. Caesar only renames letters, so the IC stays English; Vigenère mixes several
   alphabets, so it drops.
2. **Caesar:** decrypt with each of the 26 shifts and compute the **chi-squared** distance
   between the letter counts and English frequencies. The smallest distance wins.
3. **Vigenère:** for each candidate key length *L*, split the text into *L* columns. With the
   right length, each column is a plain Caesar, so its IC jumps back to ~0.066. The smallest
   such *L* is the key length (multiples of it score high too). Then each column is cracked
   like a Caesar and the shifts spell the key.
4. **XOR:** decode with each of the 256 bytes and score the output: common English letters and
   spaces earn points, control bytes cost a lot. Binary garbage scores far below readable text.

The confidence score is the share of decoded words found in a list of common English words.

## Architecture

```
ciphercrack/
├── ciphers.py     # Caesar, Vigenère and XOR encrypt/decrypt
├── analysis.py    # English frequencies, chi-squared, index of coincidence, flag regex
├── crackers.py    # cipher detection + one cracker per cipher -> CrackResult
├── report.py      # self-contained HTML report with SVG charts
└── cli.py         # `crack` and `encrypt` commands
samples/           # 3 demo challenges (fictional incident documents)
tools/make_samples.py  # regenerates samples/ with fixed keys
tests/             # unittest suite
```

The demo texts are fictional; every IP address belongs to the RFC 5737 documentation ranges
(`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

## Tests

```bash
python -m unittest discover -s tests -v
```

20 tests cover known test vectors, all 26 Caesar shifts, several Vigenère keys, XOR, cipher
detection, the three samples, HTML escaping of hostile input and the CLI end to end. CI runs them on
Python 3.10 to 3.13, checks that `tools/make_samples.py` reproduces `samples/` byte for byte,
and uploads the generated report as an artifact.

## Limits

- Statistics need material: Vigenère cracking is reliable from a few hundred letters, and gets
  shaky under ~100 letters or with keys longer than ~1/20 of the text.
- The scoring assumes English plaintext.
- These ciphers are **broken by design**: never use them to protect real data. That is the point.

## Roadmap

- [ ] Repeating-key XOR (Hamming-distance key length, like Vigenère for bytes)
- [ ] Affine and monoalphabetic substitution (hill climbing)
- [ ] Base64 / ROT47 layers auto-peeled before cracking
- [ ] French and Spanish frequency tables

## License

[MIT](LICENSE) © mattheod
