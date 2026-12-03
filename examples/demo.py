#!/usr/bin/env python3
"""
End-to-end demo of the password-cracker project.

Run it from the project root::

    python examples/demo.py

It tells the whole story in four acts, with no arguments and no network:

    1. A weak (fast, unsalted) MD5 hash falls to a dictionary attack.
    2. A rainbow table cracks the same weak hash in well under a
       millisecond — precompute once, look up instantly.
    3. A random per-password salt makes that same rainbow lookup miss.
    4. A PBKDF2 (slow, salted) hash shrugs off precomputation entirely,
       and a full credential-dump audit shows weak vs. strong side by side.

Everything here uses only the public package API, so the demo doubles as
living documentation of how to call the library from your own code.

EDUCATIONAL USE ONLY. See SECURITY.md.
"""

from __future__ import annotations

import os
import sys
import tempfile

# Allow `python examples/demo.py` from the project root without install.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from passwordCracker.attacks.dictionary import dictionary_attack
from passwordCracker.attacks.rainbow import rainbow_attack
from passwordCracker.audit import (
    audit_credentials,
    format_report,
    parse_credentials_file,
)
from passwordCracker.hasher import (
    ALGORITHM_MD5,
    ALGORITHM_PBKDF2,
    hash_password,
)

WORDLIST = os.path.join("wordlists", "common.txt")
DUMP = os.path.join("examples", "breach_dump.txt")


def banner(title: str) -> None:
    print("\n" + "=" * 64)
    print(title)
    print("=" * 64)


def main() -> int:
    banner("Act 1 — a weak MD5 hash falls to a dictionary attack")
    weak = hash_password("Summer2024!", algorithm=ALGORITHM_MD5)
    print(f"stored hash : {weak}")
    cracked = dictionary_attack(weak, WORDLIST)
    print(f"recovered   : {cracked!r}  (wordlist held 'Summer2024' + mutation)")

    banner("Act 2 — a rainbow table cracks it with an O(1) lookup")
    with tempfile.TemporaryDirectory() as tmp:
        table = os.path.join(tmp, "rainbow.json")
        print(f"recovered   : {rainbow_attack(weak, WORDLIST, table_path=table)!r}")

        banner("Act 3 — a per-password salt defeats the rainbow table")
        salted = hash_password("Summer2024!", algorithm=ALGORITHM_MD5, use_salt=True)
        print(f"salted hash : {salted}")
        result = rainbow_attack(salted, WORDLIST, table_path=table)
        print(f"recovered   : {result!r}  <- the salt broke precomputation")

    banner("Act 4 — audit a whole credential dump (weak vs. strong)")
    if os.path.isfile(DUMP):
        report = audit_credentials(parse_credentials_file(DUMP), attack="dict",
                                   wordlist_path=WORDLIST)
        print(format_report(report))
    else:
        print(f"(skipped: {DUMP} not found — run from the project root)")

    strong = hash_password("7!qZ_r9%Wm2&Lp4@xN", algorithm=ALGORITHM_PBKDF2)
    print(f"\nPBKDF2 of a random passphrase: {strong}")
    print("A dictionary attack would need that exact string in its list,")
    print("and each guess costs 100,000 hash iterations. That is the point.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
