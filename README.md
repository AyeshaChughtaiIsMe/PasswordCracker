# Password Cracker

![tests](https://github.com/AyeshaChughtaiIsMe/PasswordCracker/actions/workflows/tests.yml/badge.svg)
![python](https://img.shields.io/badge/python-3.9%E2%80%933.13-blue)
![license](https://img.shields.io/badge/license-MIT-green)
![tests count](https://img.shields.io/badge/tests-99%20passing-brightgreen)

An educational password-cracking and **password-auditing** toolkit that
demonstrates, with runnable code, *why weak passwords and fast, unsalted
hashes fail — and what stops them.*

It is offline, standard-library-only, and intended for authorized, local
learning and authorized auditing only — see [`SECURITY.md`](SECURITY.md).

> Built as a cybersecurity portfolio project. The goal is not to compete
> with Hashcat or John the Ripper, but to make the core ideas behind them
> — dictionary attacks, brute force, precomputation, salting, and key
> stretching — concrete, measurable, and testable.

---

## Contents

- [Why weak passwords fail](#why-weak-passwords-fail)
- [What it does](#what-it-does)
- [Install](#install)
- [Quickstart](#quickstart)
- [The audit workflow](#the-audit-workflow-the-real-world-use-case)
- [Command reference](#command-reference)
- [How it works](#how-it-works)
- [Testing](#testing)
- [Limitations (deliberate)](#limitations-deliberate)
- [What this project demonstrates](#what-this-project-demonstrates)
- [Security & legal](#security--legal)

---

## Why weak passwords fail

Approximate time to crack, assuming an offline attack with a consumer-grade
GPU and a wordlist like rockyou:

| Password | MD5 (fast, unsalted) | PBKDF2-SHA256 (100k iters, salted) |
|---|---|---|
| `password123` | instant | instant (in wordlist) |
| `Summer2024!` | instant | seconds (in wordlist) |
| `P@ssw0rd` | minutes | hours |
| `Kx9#mP2$vL8&nQ5@` | years | effectively forever |

The lesson is in the **middle rows**. A password being in a wordlist — or
reachable from one by a cheap mutation — is what makes it fall. Once a
password is *not* in any realistic wordlist, the per-guess cost of a slow,
salted hash turns the attack from seconds into years.

This project makes three facts concrete and testable:

1. **Weak, unsalted hashes fall instantly.** A precomputed MD5 rainbow
   table cracks a known password in under a millisecond, regardless of
   complexity.
2. **A random per-password salt breaks precomputation.** The same lookup
   against a salted hash misses — there is no table to consult.
3. **A slow hash makes guessing uneconomical.** Verifying one guess against
   PBKDF2 is measured here at **>100× the cost** of MD5, even at a reduced
   iteration count (see `tests/test_real_world_scenarios.py`).

---

## What it does

- **Two storage modes (the "defense" layer):**
  - `weak` — MD5 or SHA-256, optionally salted (the historical mistakes).
  - `strong` — PBKDF2-HMAC-SHA256 with a fresh 16-byte salt and 100,000
    iterations (a simplified version of how Django/passlib store passwords).
- **Three attacks (the "offense" layer):**
  - `dict` — dictionary attack with human-realistic mutations.
  - `brute` — brute force over a configurable charset and length.
  - `rainbow` — precomputed MD5 lookup table, cached to disk.
- **An `audit` command** that runs an attack against a whole
  `username:hash` dump and reports how many accounts are weak — the task a
  blue team actually performs.
- **Honest failure modes.** Missing/empty wordlists, shell-mangled hashes,
  and corrupt caches all fail loudly and actionably, never silently.
- **Zero third-party runtime dependencies.** Everything is `hashlib`,
  `hmac`, `itertools`, `os`, `json`, `re`, `argparse`.

---

## Install

Tested on Windows 11 + PowerShell and on Linux CI (Python 3.9–3.13).

```bash
# 1. Clone
git clone https://github.com/AyeshaChughtaiIsMe/PasswordCracker.git
cd PasswordCracker

# 2. Create and activate a virtual environment
python -m venv .venv
source .venv/bin/activate          # Linux/macOS
# .\.venv\Scripts\Activate.ps1     # Windows PowerShell

# 3. Install (editable, with dev extras: pytest + ruff)
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

This installs a `password-cracker` command. The canonical interface is
`python -m passwordCracker`, used throughout this README.

---

## Quickstart

```bash
# Generate a weak (fast, unsalted) MD5 hash
python -m passwordCracker hash --password "Summer2024!" --mode weak
# -> f065d609e55983bc6087c073c91c9bc7

# Crack it with a dictionary attack
python -m passwordCracker crack \
    --hash f065d609e55983bc6087c073c91c9bc7 \
    --attack dict --wordlist wordlists/common.txt
# -> [result] cracked: Summer2024!

# Generate a strong (PBKDF2 + salt) hash — the same wordlist attack still
# works but each guess is ~100,000× more expensive:
python -m passwordCracker hash --password "Summer2024!" --mode strong
```

See the whole story end to end — weak vs. strong, rainbow vs. salt — in one
command:

```bash
python examples/demo.py
```

> **PowerShell gotcha:** a strong hash contains `$`. In PowerShell you
> **must** single-quote it, or `$100000$...` is eaten by variable
> interpolation and you get a misleading "not cracked". The CLI detects a
> mangled hash and tells you so instead.

---

## The audit workflow (the real-world use case)

The realistic task is not cracking one hash — it is answering *"here is a
dump of our users' hashes; how exposed are we?"* The `audit` command reads a
`username:hash` file (the column order of `/etc/shadow` and most leaked DB
exports) and reports the damage:

```bash
python -m passwordCracker audit \
    --credentials examples/breach_dump.txt \
    --attack dict --wordlist wordlists/common.txt
```

```
============================================================
PASSWORD AUDIT REPORT
============================================================
  [WEAK]   alice                -> password
  [WEAK]   bob                  -> 123456
  [WEAK]   carol                -> qwerty
  [WEAK]   dave                 -> letmein
  [WEAK]   erin                 -> Summer2024
  [WEAK]   frank                -> welcome
  [WEAK]   grace                -> admin
  [WEAK]   mallory              -> password
  [strong] trent                   (not cracked)
------------------------------------------------------------
  8 of 9 hashes cracked (89%).
  Accounts that must rotate their password: alice, bob, carol, dave, erin, frank, grace, mallory
============================================================
```

Swap `--attack dict` for `--attack rainbow` and the salted user `mallory`
survives too — a precomputed table cannot touch a salted hash. That single
difference is the entire argument for salting. Pass `--redact` to hide the
recovered passwords in a report you may share. The command exits non-zero
when any hash falls, so it can gate a CI pipeline.

---

## Command reference

| Command | Purpose |
|---|---|
| `hash --password P [--mode weak\|strong] [--algorithm ...]` | Produce a hash. |
| `crack --hash H --attack dict\|brute\|rainbow [...]` | Crack a single hash. |
| `audit --credentials FILE --attack ... [--redact]` | Audit a `username:hash` dump. |

Key `crack`/`audit` options: `--wordlist PATH` (dict/rainbow),
`--max-length N` and `--charset STR` (brute), `--mode weak|strong`.
Run `python -m passwordCracker <command> --help` for the full list.

**Exit codes:** `0` success (hash printed / cracked / audit clean),
`1` not cracked / weak hashes found, `2` usage or input error.

---

## How it works

```
passwordCracker/
├── hasher.py            defense: hash + constant-time verify (weak & strong)
├── audit.py             crack a username:hash dump, produce a report
├── attacks/
│   ├── dictionary.py    wordlist + mutations, verify per guess
│   ├── brute.py         itertools.product over a charset, with a time limit
│   └── rainbow.py       precomputed MD5 table, content-hash-validated cache
└── __main__.py          argparse CLI (hash / crack / audit)
```

Design choices worth noting:

- **Format-driven verification.** `verify_password` detects the hash format
  (unsalted / salted / PBKDF2) from its shape, so the attacks never hard-code
  an algorithm — a dictionary attack works unchanged against a strong hash,
  it is just slower. That is the point.
- **Constant-time comparison** (`hmac.compare_digest`) everywhere, so the
  defender's side is modelled correctly too.
- **Cache keyed on wordlist *content*, not mtime.** An earlier mtime-based
  cache went stale on Windows when a file was rewritten within one timestamp
  tick; a SHA-256 of the contents is bulletproof.
- **BOM-aware wordlist reading.** Wordlists saved by Notepad/Excel begin
  with a UTF-8 BOM; reading them naively turns the first entry into
  `﻿password` and silently breaks the most common password. The readers
  open files BOM-aware, with a regression test to prove it.

---

## Testing

99 tests, run on Linux and Windows across Python 3.10–3.12 in CI.

```bash
python -m pytest            # run everything
ruff check passwordCracker tests   # lint
```

The suite is split into unit tests (one per module) and a **real-world
scenario** suite (`tests/test_real_world_scenarios.py`) where each test
reconstructs a situation a security engineer actually faces:

| Scenario | What it models |
|---|---|
| Auditing a breached DB dump | The core job: how many users are exposed? |
| Unsalted hashes expose reuse | The LinkedIn-2012 lesson; salting is the fix |
| PBKDF2 work factor | Why OWASP mandates slow KDFs (measured >100×) |
| Password reuse → credential stuffing | A weak site breaks a strong one |
| Real top passwords vs. a passphrase | Length/randomness beats wordlists |
| CLI round-trip (subprocess) | The shipped command works as run |
| BOM-encoded wordlist | A Notepad-saved wordlist still cracks |

A manual, human-readable testing log is in [`TESTING.md`](TESTING.md).

---

## Limitations (deliberate)

- The `rainbow` attack is a plain `{hash: plaintext}` dictionary, not a
  chained-reduction table. It demonstrates the same precompute-then-lookup
  property without the chaining complexity.
- No GPU acceleration, no rule-based mangling, no rockyou-scale wordlists.
- `brute` and `rainbow` are refused against strong hashes at the CLI — a
  teaching constraint (they would run for hours), not a technical one.

---

## What this project demonstrates

For reviewers: this project shows I can

- implement and correctly *use* cryptographic primitives (PBKDF2, salting,
  constant-time comparison) and explain the threat model behind each;
- turn a security concept into a clean, documented, dependency-free Python
  package with a real CLI and a genuine use case (auditing);
- write tests that assert *behaviour and security properties*, including
  scenario tests grounded in real breaches, and reach 93% line coverage;
- find and fix real bugs (a BOM-corrupted wordlist, an algorithm-blind
  salted verifier, a broken README) and guard each with a regression test;
- ship it professionally: CI across OSes and Python versions, linting, a
  changelog, a security policy, and reproducible examples.

---

## Security & legal

**Authorized, educational use only.** Use this tool only on hashes you
generated yourself or are explicitly authorized to test. Unauthorized access
to computer systems is a crime (US CFAA, UK Computer Misuse Act, EU Directive
2013/40/EU). Full policy: [`SECURITY.md`](SECURITY.md).

## License

MIT — see [`LICENSE`](LICENSE). Use responsibly.
