"""
Unit tests for passwordCracker.audit.

These cover the auditor's parsing and reporting logic in isolation. The
realistic end-to-end behaviour (auditing a breach dump, salted vs. strong
users) lives in tests/test_real_world_scenarios.py.
"""

from __future__ import annotations

import pytest
from passwordCracker.audit import (
    AuditReport,
    CredentialResult,
    audit_credentials,
    format_report,
    parse_credentials_file,
)
from passwordCracker.hasher import ALGORITHM_MD5, hash_password

# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def test_parse_splits_on_first_colon_only(tmp_path):
    """A salted hash contains a colon; the username split must not break it."""
    salted = hash_password("pw", algorithm=ALGORITHM_MD5, use_salt=True)
    assert ":" in salted
    path = tmp_path / "creds.txt"
    path.write_text(f"alice:{salted}\n", encoding="utf-8")
    pairs = parse_credentials_file(str(path))
    assert pairs == [("alice", salted)]


def test_parse_skips_comments_and_blanks(tmp_path):
    path = tmp_path / "creds.txt"
    path.write_text(
        "# header\n\nalice:5f4dcc3b5aa765d61d8327deb882cf99\n  \n",
        encoding="utf-8",
    )
    assert parse_credentials_file(str(path)) == [
        ("alice", "5f4dcc3b5aa765d61d8327deb882cf99")
    ]


def test_parse_tolerates_utf8_bom(tmp_path):
    path = tmp_path / "creds.txt"
    path.write_bytes(b"\xef\xbb\xbfalice:5f4dcc3b5aa765d61d8327deb882cf99\n")
    assert parse_credentials_file(str(path))[0][0] == "alice"


def test_parse_missing_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError, match="credentials file not found"):
        parse_credentials_file(str(tmp_path / "nope.txt"))


def test_parse_empty_file_raises(tmp_path):
    path = tmp_path / "creds.txt"
    path.write_text("# only comments\n", encoding="utf-8")
    with pytest.raises(ValueError, match="no credentials found"):
        parse_credentials_file(str(path))


def test_parse_line_without_colon_raises_with_line_number(tmp_path):
    path = tmp_path / "creds.txt"
    path.write_text("alice:abc\nmalformed-line\n", encoding="utf-8")
    with pytest.raises(ValueError, match="line 2"):
        parse_credentials_file(str(path))


def test_parse_empty_username_or_hash_raises(tmp_path):
    path = tmp_path / "creds.txt"
    path.write_text("alice:\n", encoding="utf-8")
    with pytest.raises(ValueError, match="empty username or hash"):
        parse_credentials_file(str(path))


# ---------------------------------------------------------------------------
# Reporting / aggregation
# ---------------------------------------------------------------------------

def test_crack_rate_and_counts():
    report = AuditReport(
        [
            CredentialResult("a", "h1", "password"),
            CredentialResult("b", "h2", None),
            CredentialResult("c", "h3", "123456"),
            CredentialResult("d", "h4", None),
        ]
    )
    assert report.total == 4
    assert report.cracked_count == 2
    assert report.crack_rate == 0.5
    assert {r.username for r in report.cracked} == {"a", "c"}


def test_crack_rate_of_empty_report_is_zero():
    assert AuditReport([]).crack_rate == 0.0


def test_format_report_reveals_passwords_by_default():
    report = AuditReport([CredentialResult("alice", "h", "secret")])
    text = format_report(report)
    assert "alice" in text and "secret" in text and "WEAK" in text


def test_format_report_redacts_when_asked():
    report = AuditReport([CredentialResult("alice", "h", "secret")])
    text = format_report(report, reveal=False)
    assert "secret" not in text
    assert "<redacted>" in text


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------

def test_audit_rejects_unknown_attack():
    with pytest.raises(ValueError, match="unknown attack"):
        audit_credentials([("a", "h")], attack="telepathy")
