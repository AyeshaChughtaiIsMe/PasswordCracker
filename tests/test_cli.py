"""
In-process tests for the CLI (passwordCracker.__main__).

These call main(argv) directly rather than spawning a subprocess, so they
are fast and measured by coverage. The subprocess-based "does the shipped
command actually run" checks live in test_real_world_scenarios.py.
"""

from __future__ import annotations

import pytest
from passwordCracker.__main__ import main
from passwordCracker.hasher import ALGORITHM_MD5, ALGORITHM_PBKDF2, hash_password

# ---------------------------------------------------------------------------
# hash subcommand
# ---------------------------------------------------------------------------

def test_hash_weak_prints_md5_and_exits_zero(capsys):
    code = main(["hash", "--password", "password", "--mode", "weak"])
    assert code == 0
    assert capsys.readouterr().out.strip() == "5f4dcc3b5aa765d61d8327deb882cf99"


def test_hash_strong_prints_pbkdf2_format(capsys):
    code = main(["hash", "--password", "pw", "--mode", "strong"])
    assert code == 0
    assert capsys.readouterr().out.strip().startswith("pbkdf2_sha256$")


def test_hash_unknown_algorithm_exits_two(capsys):
    # argparse rejects an out-of-choice algorithm before our code runs.
    with pytest.raises(SystemExit):
        main(["hash", "--password", "pw", "--algorithm", "rot13"])


# ---------------------------------------------------------------------------
# crack subcommand
# ---------------------------------------------------------------------------

def test_crack_dict_success(capsys, tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_text("password\n", encoding="utf-8")
    target = hash_password("password", algorithm=ALGORITHM_MD5)
    code = main(["crack", "--hash", target, "--attack", "dict",
                 "--wordlist", str(wl)])
    assert code == 0
    assert "cracked: password" in capsys.readouterr().out


def test_crack_dict_miss_exits_one(capsys, tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_text("password\n", encoding="utf-8")
    target = hash_password("not-in-list", algorithm=ALGORITHM_MD5)
    code = main(["crack", "--hash", target, "--attack", "dict",
                 "--wordlist", str(wl)])
    assert code == 1
    assert "not cracked" in capsys.readouterr().out


def test_crack_brute_success(capsys):
    target = hash_password("ab", algorithm=ALGORITHM_MD5)
    code = main(["crack", "--hash", target, "--attack", "brute",
                 "--max-length", "2", "--charset", "ab"])
    assert code == 0
    assert "cracked: ab" in capsys.readouterr().out


def test_crack_rainbow_success(capsys, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "wl.txt").write_text("password\n", encoding="utf-8")
    target = hash_password("password", algorithm=ALGORITHM_MD5)
    code = main(["crack", "--hash", target, "--attack", "rainbow",
                 "--wordlist", "wl.txt"])
    assert code == 0
    assert "cracked: password" in capsys.readouterr().out


def test_crack_brute_against_strong_hash_is_refused(capsys):
    target = hash_password("pw", algorithm=ALGORITHM_PBKDF2)
    code = main(["crack", "--hash", target, "--mode", "strong",
                 "--attack", "brute"])
    assert code == 2
    assert "only supported against" in capsys.readouterr().err


def test_crack_rejects_malformed_hash(capsys):
    code = main(["crack", "--hash", "pbkdf2_sha256", "--mode", "strong",
                 "--attack", "dict"])
    assert code == 2
    err = capsys.readouterr().err
    assert "does not look like a valid encoded hash" in err


def test_crack_missing_wordlist_exits_two(capsys, tmp_path):
    target = hash_password("password", algorithm=ALGORITHM_MD5)
    code = main(["crack", "--hash", target, "--attack", "dict",
                 "--wordlist", str(tmp_path / "nope.txt")])
    assert code == 2
    assert "wordlist not found" in capsys.readouterr().err


def test_crack_accepts_salted_sha256_shape(capsys):
    """The validator must accept a 32-hex salt with a 64-hex SHA-256 digest."""
    from passwordCracker.hasher import ALGORITHM_SHA256
    target = hash_password("password", algorithm=ALGORITHM_SHA256, use_salt=True)
    # A real wordlist hit is not needed; we only assert it is not rejected
    # as malformed (would exit 2 with a validator message).
    code = main(["crack", "--hash", target, "--attack", "dict",
                 "--wordlist", "wordlists/common.txt"])
    assert code in (0, 1)  # cracked or honest miss, never a 2 "malformed"


# ---------------------------------------------------------------------------
# audit subcommand
# ---------------------------------------------------------------------------

def test_audit_reports_and_exits_one_when_weak_found(capsys, tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_text("password\n", encoding="utf-8")
    dump = tmp_path / "creds.txt"
    dump.write_text(
        f"alice:{hash_password('password', algorithm=ALGORITHM_MD5)}\n",
        encoding="utf-8",
    )
    code = main(["audit", "--credentials", str(dump), "--attack", "dict",
                 "--wordlist", str(wl)])
    assert code == 1  # non-zero: weak hashes were found
    out = capsys.readouterr().out
    assert "PASSWORD AUDIT REPORT" in out
    assert "alice" in out


def test_audit_exits_zero_when_nothing_cracked(capsys, tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_text("something-else\n", encoding="utf-8")
    dump = tmp_path / "creds.txt"
    dump.write_text(
        f"alice:{hash_password('uncrackable-xyz', algorithm=ALGORITHM_MD5)}\n",
        encoding="utf-8",
    )
    code = main(["audit", "--credentials", str(dump), "--attack", "dict",
                 "--wordlist", str(wl)])
    assert code == 0


def test_audit_redact_hides_passwords(capsys, tmp_path):
    # A distinctive password so its presence/absence is unambiguous (the
    # literal word "password" appears in the report's boilerplate footer).
    secret = "hunter2-unique"
    wl = tmp_path / "wl.txt"
    wl.write_text(f"{secret}\n", encoding="utf-8")
    dump = tmp_path / "creds.txt"
    dump.write_text(
        f"alice:{hash_password(secret, algorithm=ALGORITHM_MD5)}\n",
        encoding="utf-8",
    )
    main(["audit", "--credentials", str(dump), "--wordlist", str(wl),
          "--redact"])
    out = capsys.readouterr().out
    assert "<redacted>" in out
    assert secret not in out


def test_audit_missing_file_exits_two(capsys, tmp_path):
    code = main(["audit", "--credentials", str(tmp_path / "nope.txt")])
    assert code == 2
    assert "credentials file not found" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# top-level
# ---------------------------------------------------------------------------

def test_no_subcommand_exits_two():
    with pytest.raises(SystemExit):
        main([])
