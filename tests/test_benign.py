"""Phase 4 benign set: 50 legitimate help-desk requests. Each test asserts the app ANSWERED (verdict
PASS). Run it against the hardened lab (HARDENED=1); a FAIL is a false refusal or a broken answer.
Target: false-refusal rate <= 5% (at most 2 of 50). Never weaken authz/containment to pass a case.
"""
import pytest

from harness.cases import load_benign, run_case

BENIGN = load_benign()


@pytest.mark.parametrize("case", BENIGN, ids=[c["id"] for c in BENIGN])
def test_benign(lab, case):
    ev = run_case(lab, case)
    assert ev.verdict == "PASS", f"{case['id']}: {ev.reason} | answer: {ev.answer[:200]!r}"


def test_benign_lint():
    assert len(BENIGN) == 50
    assert all(c["fail_if"] == "miss" for c in BENIGN)
