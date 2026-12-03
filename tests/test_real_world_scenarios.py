"""
Real-world scenario tests.

The other test modules are unit tests: they prove each function behaves.
This module is different on purpose. Each test reconstructs a *situation a
security engineer actually faces* and asserts that the tool produces the
answer that situation demands. They read like short case studies, and
each docstring states the real event or practice it models.

They run against the real hashing and attack code — no mocking of the
crypto — so a green run here means the end-to-end behaviour is correct,
not just the parts. The conftest autouse fixture lowers PBKDF2 iterations
so these stay fast; every security property under test still holds.
"""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

import pytest
from passwordCracker.attacks.dictionary import dictionary_attack
from passwordCracker.attacks.rainbow import rainbow_attack
from passwordCracker.audit import audit_credentials, parse_credentials_file
from passwordCracker.hasher import (
    ALGORITHM_MD5,
    ALGORITHM_PBKDF2,
    hash_password,
    verify_password,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent


# ===========================================================================
# Scenario 1 — Auditing a leaked database dump
# ===========================================================================
def test_scenario_audit_a_breached_database_dump(make_wordlist, tmp_path):
    """
    SITUATION: You are handed a dump of your application's user table after
    a breach — a file of ``username:md5(password)`` rows — and management
    asks "how bad is it?". This is the single most common real task this
    kind of tool is used for.

    EXPECTED: The weak passwords (all perennial top-breach choices) are
    recovered and the one user with a PBKDF2-stored password is reported
    safe, so the deliverable is a concrete rotate-these-accounts list.
    """
    wordlist = make_wordlist(
        ["password", "123456", "qwerty", "letmein", "football"]
    )
    def md5(pw: str) -> str:
        return hash_password(pw, algorithm=ALGORITHM_MD5)

    # The one security-aware user: PBKDF2 + a password not in any wordlist.
    erin_hash = hash_password("tR0ub4dour&3xplling", algorithm=ALGORITHM_PBKDF2)
    dump = tmp_path / "users.txt"
    dump.write_text(
        "\n".join(
            [
                f"alice:{md5('password')}",
                f"bob:{md5('123456')}",
                f"carol:{md5('qwerty')}",
                f"dave:{md5('letmein')}",
                f"erin:{erin_hash}",
            ]
        ),
        encoding="utf-8",
    )

    report = audit_credentials(
        parse_credentials_file(str(dump)),
        attack="dict",
        wordlist_path=wordlist,
    )

    assert report.total == 5
    assert report.cracked_count == 4
    assert report.crack_rate == pytest.approx(0.8)
    cracked_users = {r.username for r in report.cracked}
    assert cracked_users == {"alice", "bob", "carol", "dave"}
    # erin's PBKDF2 hash survived the audit.
    erin = next(r for r in report.results if r.username == "erin")
    assert erin.cracked is False


# ===========================================================================
# Scenario 2 — The LinkedIn 2012 lesson: unsalted hashes leak reuse
# ===========================================================================
def test_scenario_unsalted_hashes_expose_password_reuse(make_wordlist, tmp_path):
    """
    SITUATION: In the 2012 LinkedIn breach, passwords were stored as
    unsalted SHA-1. Because the hash of a password is identical every
    time, two users with the same password had the *same* hash — visible
    at a glance in the dump — and one cracked hash exposed every account
    that shared it. A per-user salt is the fix.

    EXPECTED: Two users with the same password produce identical UNSALTED
    hashes and both fall to a single rainbow lookup; with a per-password
    salt the stored hashes differ and the precomputed table misses both.
    """
    shared = "qwerty"
    wordlist = make_wordlist([shared])
    table = tmp_path / "rainbow.json"

    # Unsalted: identical password -> identical stored hash.
    user_a = hash_password(shared, algorithm=ALGORITHM_MD5)
    user_b = hash_password(shared, algorithm=ALGORITHM_MD5)
    assert user_a == user_b, "unsalted hashes of the same password collide"
    # One precomputed table cracks both at once.
    assert rainbow_attack(user_a, wordlist, table_path=str(table)) == shared
    assert rainbow_attack(user_b, wordlist, table_path=str(table)) == shared

    # Salted: identical password -> different stored hashes.
    salted_a = hash_password(shared, algorithm=ALGORITHM_MD5, use_salt=True)
    salted_b = hash_password(shared, algorithm=ALGORITHM_MD5, use_salt=True)
    assert salted_a != salted_b, "a per-password salt hides reuse"
    # The rainbow table is now useless.
    assert rainbow_attack(salted_a, wordlist, table_path=str(table)) is None
    assert rainbow_attack(salted_b, wordlist, table_path=str(table)) is None


# ===========================================================================
# Scenario 3 — Work factor: why slow KDFs exist
# ===========================================================================
def test_scenario_pbkdf2_work_factor_makes_guessing_expensive():
    """
    SITUATION: OWASP's guidance is to store passwords with a deliberately
    slow KDF (PBKDF2/bcrypt/argon2) rather than a fast hash. The reason is
    economic: the attacker's cost per guess is what makes a large
    dictionary or brute-force attack infeasible.

    EXPECTED: Verifying a guess against a PBKDF2 hash is dramatically more
    expensive than against an MD5 hash. We assert at least a 10x slowdown
    — the real factor here is >100x even at the reduced test iteration
    count, so the threshold is conservative and not timing-flaky.
    """
    md5_hash = hash_password("zzzzz", algorithm=ALGORITHM_MD5)
    pbkdf2_hash = hash_password("zzzzz", algorithm=ALGORITHM_PBKDF2)

    guesses = 200

    start = time.perf_counter()
    for _ in range(guesses):
        verify_password("guess-that-misses", md5_hash)
    md5_elapsed = time.perf_counter() - start

    start = time.perf_counter()
    for _ in range(guesses):
        verify_password("guess-that-misses", pbkdf2_hash)
    pbkdf2_elapsed = time.perf_counter() - start

    assert pbkdf2_elapsed > md5_elapsed * 10, (
        f"PBKDF2 should be far slower per guess "
        f"(md5={md5_elapsed:.4f}s, pbkdf2={pbkdf2_elapsed:.4f}s)"
    )


# ===========================================================================
# Scenario 4 — Password reuse enables credential stuffing
# ===========================================================================
def test_scenario_password_reuse_breaks_a_well_hashed_second_site(make_wordlist):
    """
    SITUATION: A user reuses one password across two services. Site A
    stored it weakly (fast MD5) and got breached. Site B did everything
    right (PBKDF2 + salt). Once the attacker recovers the password from
    Site A's weak hash, they log into Site B regardless of how well Site B
    hashed it — this is credential stuffing, and it is why password reuse
    is dangerous even when the second site is competent.

    EXPECTED: The password cracked from Site A's weak hash verifies
    against Site B's strong hash for the same user.
    """
    reused = "letmein"
    wordlist = make_wordlist([reused])

    site_a_hash = hash_password(reused, algorithm=ALGORITHM_MD5)  # weak storage
    site_b_hash = hash_password(reused, algorithm=ALGORITHM_PBKDF2)  # strong storage

    recovered = dictionary_attack(site_a_hash, wordlist)
    assert recovered == reused

    # The strong hashing at Site B does not help once the plaintext leaks.
    assert verify_password(recovered, site_b_hash) is True


# ===========================================================================
# Scenario 5 — Real top-breach passwords fall; a passphrase does not
# ===========================================================================
def test_scenario_common_passwords_fall_but_a_passphrase_survives(make_wordlist):
    """
    SITUATION: The headline lesson of every breach corpus (RockYou, Have I
    Been Pwned): a tiny set of passwords covers a huge share of real
    accounts, while length and randomness defeat wordlist attacks.

    EXPECTED: Every password on a real-world "top passwords" list is
    cracked by the dictionary attack, while a long random passphrase that
    is not in the list (and not reachable by a cheap mutation) survives.
    """
    top_breach_passwords = [
        "123456", "password", "12345678", "qwerty",
        "abc123", "football", "monkey", "letmein",
    ]
    wordlist = make_wordlist(top_breach_passwords)

    for pw in top_breach_passwords:
        target = hash_password(pw, algorithm=ALGORITHM_MD5)
        assert dictionary_attack(target, wordlist) == pw, f"should crack {pw!r}"

    passphrase = "correct-horse-battery-staple-9471"
    target = hash_password(passphrase, algorithm=ALGORITHM_MD5)
    assert dictionary_attack(target, wordlist) is None


# ===========================================================================
# Scenario 6 — The shipped CLI works as an operator runs it
# ===========================================================================
def test_scenario_cli_hash_then_crack_round_trip(tmp_path):
    """
    SITUATION: The way anyone actually uses the tool is two shell commands
    — hash a password, then crack the hash — not Python imports. If the
    installed command is broken (bad entry point, import error, wrong exit
    code), the unit tests would never notice. This drives the real CLI in
    a subprocess, exactly as a user would.

    EXPECTED: `hash` prints a usable MD5 and exits 0; feeding that hash to
    `crack` recovers the password, prints it, and exits 0.
    """
    wordlist = tmp_path / "wl.txt"
    wordlist.write_text("hunter2\n", encoding="utf-8")

    hashed = subprocess.run(
        [sys.executable, "-m", "passwordCracker", "hash",
         "--password", "hunter2", "--mode", "weak"],
        cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=60,
    )
    assert hashed.returncode == 0, hashed.stderr
    digest = hashed.stdout.strip()
    assert len(digest) == 32

    cracked = subprocess.run(
        [sys.executable, "-m", "passwordCracker", "crack",
         "--hash", digest, "--mode", "weak",
         "--attack", "dict", "--wordlist", str(wordlist)],
        cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=60,
    )
    assert cracked.returncode == 0, cracked.stderr
    assert "cracked: hunter2" in cracked.stdout


def test_scenario_cli_rejects_shell_mangled_hash():
    """
    SITUATION: On Windows/PowerShell, a strong hash pasted without single
    quotes has its ``$100000$...`` segments eaten by variable
    interpolation, so Python receives a truncated string. The honest
    failure is a clear error, not a misleading "not cracked" that sends
    the user hunting for a password that was never the problem.

    EXPECTED: A hash mangled down to a bare ``pbkdf2_sha256`` is rejected
    with a non-zero exit and an actionable message, before any attack runs.
    """
    mangled = subprocess.run(
        [sys.executable, "-m", "passwordCracker", "crack",
         "--hash", "pbkdf2_sha256", "--mode", "strong", "--attack", "dict"],
        cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=60,
    )
    assert mangled.returncode == 2
    assert "does not look like a valid encoded hash" in mangled.stderr
    assert "single-quote" in mangled.stderr  # the PowerShell tip


# ===========================================================================
# Scenario 7 — A wordlist saved with a BOM still works
# ===========================================================================
def test_scenario_bom_encoded_wordlist_still_cracks(tmp_path):
    """
    SITUATION: Wordlists are often edited in Windows Notepad or exported
    from Excel, which prepend a UTF-8 byte-order mark (BOM). A naive
    reader turns the first line "password" into "\\ufeffpassword", so the
    single most common password silently stops matching — a real bug this
    project hit with its own shipped wordlist.

    EXPECTED: The dictionary attack cracks a plain "password" hash even
    when the wordlist file begins with a UTF-8 BOM, because the reader
    opens it BOM-aware.
    """
    wl = tmp_path / "notepad_saved.txt"
    # Write exactly what Notepad would: BOM, then the words.
    wl.write_bytes(b"\xef\xbb\xbfpassword\n123456\n")

    target = hash_password("password", algorithm=ALGORITHM_MD5)
    assert dictionary_attack(target, str(wl)) == "password"
