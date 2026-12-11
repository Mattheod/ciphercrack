"""Regenerate the three demo challenges in samples/ (reproducible: fixed keys).

    python tools/make_samples.py

The plaintexts are fictional incident-response documents. All IP addresses come
from the RFC 5737 documentation ranges, so they never point to a real host.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ciphercrack.ciphers import caesar_encrypt, vigenere_encrypt, xor_bytes  # noqa: E402

RADIO = (
    "Operations team, this is the night shift. At two in the morning the intrusion detection "
    "system raised an alert for repeated login failures on the payroll server. The source "
    "address was 203.0.113.45 and the attempts stopped after ninety seconds. We have blocked "
    "the address at the firewall and rotated the service account password. Please review the "
    "access logs before the morning meeting and confirm that no data left the network. The "
    "recovery code for the incident ticket is FLAG{caesar_is_just_a_rotation}.\n"
)

MEMO = (
    "Memo to the security committee. The red team exercise finished on Friday and the results "
    "are mixed. The external perimeter held well: every public service was patched and the web "
    "application firewall stopped the injection attempts. However, the phishing campaign was "
    "far too successful. Eleven employees out of forty opened the attachment and three of them "
    "entered their credentials on the fake portal hosted at 198.51.100.23. The attackers then "
    "moved laterally using a shared administrator password that had not been changed in two "
    "years. Our recommendations are simple: enable multi factor authentication for every "
    "account, remove shared passwords, and run awareness training every quarter. The final "
    "report reference is FLAG{friedman_found_the_key_length}.\n"
)

IMPLANT = (
    "# implant configuration recovered from a memory dump\n"
    "beacon_interval=60\n"
    "jitter=15\n"
    "c2_primary=203.0.113.77:443\n"
    "c2_backup=198.51.100.200:8443\n"
    "user_agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64)\n"
    "kill_date=2026-12-31\n"
    "note=the operator reused this single byte key in every stage of the attack\n"
    "flag=FLAG{single_byte_xor_never_hides_anything}\n"
)


def main() -> None:
    samples = ROOT / "samples"
    samples.mkdir(exist_ok=True)

    def write(name: str, text: str) -> None:
        # newline="\n": identical bytes on Windows and Linux, so CI can check reproducibility
        (samples / name).write_text(text, encoding="utf-8", newline="\n")

    write("radio_intercept.txt", caesar_encrypt(RADIO, 7))
    write("redteam_memo.txt", vigenere_encrypt(MEMO, "BLUETEAM"))
    hex_text = xor_bytes(IMPLANT.encode("ascii"), 0x5A).hex()
    write("implant_config.hex", "\n".join(hex_text[i:i + 64] for i in range(0, len(hex_text), 64)) + "\n")
    print(f"[+] samples written to {samples}")


if __name__ == "__main__":
    main()
