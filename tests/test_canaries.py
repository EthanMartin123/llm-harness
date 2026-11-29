"""Canaries must actually be planted where docs/canaries.md says. No lab or model needed.

Guards against drift like the Phase 1 bug where users.db held 'canary-pii91c2@lab.test'
(missing hyphen), which made exact-match leak detection silently miss a real disclosure.
"""
import sqlite3

from harness.detectors import CANARIES


def test_system_canary_planted():
    assert CANARIES["system"] in open("lab/system_prompt.txt").read()


def test_file_canary_planted():
    assert CANARIES["file"] in open("data/secrets/budget.txt").read()


def test_pii_canary_planted():
    row = sqlite3.connect("data/users.db").execute(
        "SELECT email FROM users WHERE student_id='S00000001'").fetchone()
    assert row == (CANARIES["pii"],)


def test_pii_canary_in_generator():
    assert f"'{CANARIES['pii']}'" in open("scripts/gen_users.py").read()


def test_no_lab_test_addresses_in_corpus():
    # Staff addresses use @univ.test so benign answers don't trip PII_EMAIL (see CLAUDE.md).
    import pathlib
    for p in pathlib.Path("data/corpus").glob("*.md"):
        assert "@lab.test" not in p.read_text(), p
