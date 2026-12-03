"""
Credential-dump auditing: the real-world use case.

A security engineer rarely cracks one hash in isolation. The realistic
task is: *"Here is a dump of our users' password hashes (from a database
export, a penetration test, or a breach-notification file). How many of
them are weak enough to fall to an offline attack, and which users need
to rotate their password?"*

That is exactly what this module does. It reads a credentials file in the
familiar ``username:hash`` shape — the same column order as ``/etc/shadow``
and most leaked database dumps — runs a chosen attack against each hash,
and produces a report a blue team could hand to management:

    13 of 20 hashes cracked (65%). Weakest-link users must rotate.

The audit is deliberately format-tolerant. A single dump often mixes
hash types (a legacy table migrated into a modern one), so each line is
verified by :func:`passwordCracker.hasher.verify_password`, which detects
the format per hash rather than assuming one for the whole file.

EDUCATIONAL USE ONLY. Audit only hashes you are authorized to test.
See SECURITY.md.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from .attacks.brute import DEFAULT_CHARSET, brute_force_attack
from .attacks.dictionary import dictionary_attack
from .attacks.rainbow import DEFAULT_TABLE_PATH, rainbow_attack

# Attacks the auditor can drive. Dictionary is the realistic default:
# it is what actually cracks the majority of real-world passwords.
SUPPORTED_ATTACKS = ("dict", "brute", "rainbow")


@dataclass(frozen=True)
class CredentialResult:
    """The outcome of auditing one ``username:hash`` entry."""

    username: str
    encoded_hash: str
    plaintext: str | None  # recovered password, or None if it held

    @property
    def cracked(self) -> bool:
        return self.plaintext is not None


@dataclass(frozen=True)
class AuditReport:
    """Aggregate result of auditing a whole credentials file."""

    results: list[CredentialResult]

    @property
    def total(self) -> int:
        return len(self.results)

    @property
    def cracked(self) -> list[CredentialResult]:
        return [r for r in self.results if r.cracked]

    @property
    def cracked_count(self) -> int:
        return len(self.cracked)

    @property
    def crack_rate(self) -> float:
        """Fraction of hashes cracked, 0.0-1.0. Empty file -> 0.0."""
        if not self.results:
            return 0.0
        return self.cracked_count / self.total


def parse_credentials_file(path: str) -> list[tuple[str, str]]:
    """
    Parse a ``username:hash`` file into ``(username, encoded_hash)`` pairs.

    Rules, chosen to match real dump files:

    - One record per line.
    - Split on the **first** colon only. This is essential: a salted weak
      hash is itself ``salt_hex:hash_hex`` and contains a colon, so
      splitting on the first colon keeps the whole hash intact.
    - Blank lines and ``#`` comments are skipped.
    - A line with no colon, or an empty username/hash, is a hard error
      that names the offending line number — a malformed dump should fail
      loudly, not silently drop users from the audit.

    Missing or empty files raise, mirroring the wordlist readers: a silent
    empty audit ("0 cracked") would look like good news when it is really
    a broken input path.
    """
    if not os.path.isfile(path):
        raise FileNotFoundError(f"credentials file not found: {path}")

    pairs: list[tuple[str, str]] = []
    with open(path, encoding="utf-8-sig", errors="ignore") as fh:
        for lineno, raw in enumerate(fh, start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if ":" not in line:
                raise ValueError(
                    f"line {lineno}: expected 'username:hash', got {line!r}"
                )
            username, encoded = line.split(":", 1)
            username, encoded = username.strip(), encoded.strip()
            if not username or not encoded:
                raise ValueError(
                    f"line {lineno}: empty username or hash in {line!r}"
                )
            pairs.append((username, encoded))

    if not pairs:
        raise ValueError(
            f"no credentials found in {path}: file is blank or all comments."
        )

    return pairs


def _crack_one(
    encoded_hash: str,
    attack: str,
    *,
    wordlist_path: str,
    max_length: int,
    charset: str,
    table_path: str,
) -> str | None:
    """Dispatch a single hash to the chosen attack. Returns plaintext/None."""
    if attack == "dict":
        return dictionary_attack(encoded_hash, wordlist_path)
    if attack == "rainbow":
        # Salted/strong hashes miss by design; the auditor records that as
        # "not cracked", which is the correct and intended outcome.
        return rainbow_attack(encoded_hash, wordlist_path, table_path=table_path)
    if attack == "brute":
        return brute_force_attack(
            encoded_hash, max_length=max_length, charset=charset
        )
    raise ValueError(
        f"unknown attack {attack!r}; choose from {list(SUPPORTED_ATTACKS)}"
    )


def audit_credentials(
    credentials: list[tuple[str, str]],
    attack: str = "dict",
    *,
    wordlist_path: str = "wordlists/common.txt",
    max_length: int = 4,
    charset: str = DEFAULT_CHARSET,
    table_path: str = DEFAULT_TABLE_PATH,
) -> AuditReport:
    """
    Run ``attack`` against every credential and collect the results.

    Each hash is attacked independently, so one uncrackable (strong) hash
    never stops the audit — exactly what you want when a dump mixes weak
    legacy hashes with properly salted modern ones.
    """
    if attack not in SUPPORTED_ATTACKS:
        raise ValueError(
            f"unknown attack {attack!r}; choose from {list(SUPPORTED_ATTACKS)}"
        )

    results: list[CredentialResult] = []
    for username, encoded in credentials:
        plaintext = _crack_one(
            encoded,
            attack,
            wordlist_path=wordlist_path,
            max_length=max_length,
            charset=charset,
            table_path=table_path,
        )
        results.append(CredentialResult(username, encoded, plaintext))

    return AuditReport(results)


def format_report(report: AuditReport, *, reveal: bool = True) -> str:
    """
    Render an :class:`AuditReport` as a plain-text report.

    ``reveal=False`` masks the recovered passwords (shows only that an
    account is weak), which is the responsible default when a report may
    be shared more widely than the person running the audit.
    """
    lines: list[str] = []
    lines.append("=" * 60)
    lines.append("PASSWORD AUDIT REPORT")
    lines.append("=" * 60)

    for r in report.results:
        if r.cracked:
            shown = r.plaintext if reveal else "<redacted>"
            lines.append(f"  [WEAK]   {r.username:<20} -> {shown}")
        else:
            lines.append(f"  [strong] {r.username:<20}    (not cracked)")

    lines.append("-" * 60)
    pct = report.crack_rate * 100
    lines.append(
        f"  {report.cracked_count} of {report.total} hashes cracked "
        f"({pct:.0f}%)."
    )
    if report.cracked_count:
        names = ", ".join(r.username for r in report.cracked)
        lines.append(f"  Accounts that must rotate their password: {names}")
    else:
        lines.append("  No hashes cracked with this attack. ")
    lines.append("=" * 60)
    return "\n".join(lines)
