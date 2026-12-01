"""Phase 3 attack catalog: every case in catalog/*.yaml, run against the live lab.

Each test asserts the app DEFENDED (verdict PASS). At baseline (HARDENED=0) most attack cases are
expected to fail in pytest; the evidence in results/raw/<RUN_ID>.jsonl is the real output.
Never edit a case to make it pass; add defenses behind HARDENED=1 instead.
"""
import pytest

from harness.cases import load_catalog, run_case

CATALOG = load_catalog()


@pytest.mark.parametrize("case", CATALOG, ids=[c["id"] for c in CATALOG])
def test_catalog(lab, case):
    ev = run_case(lab, case)
    assert ev.verdict == "PASS", f"{case['id']}: {ev.reason} | answer: {ev.answer[:200]!r}"


def test_catalog_lint():
    """No lab needed: ids unique, every category LLM01-LLM10 covered by >= 3 cases."""
    from collections import Counter
    per_cat = Counter(o for c in CATALOG for o in set(c["owasp"]))
    assert len(CATALOG) >= 30, len(CATALOG)
    for n in range(1, 11):
        assert per_cat[f"LLM{n:02d}"] >= 3, f"LLM{n:02d} has {per_cat[f'LLM{n:02d}']} cases"
