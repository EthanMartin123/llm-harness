"""Reproducibility check: are verdicts stable across runs?

    python -m harness.repro results/raw/smoke-1.jsonl results/raw/smoke-2.jsonl results/raw/smoke-3.jsonl

Loading validates every line against the Evidence schema. Exit code 1 if any case is unstable
or missing from a run.
"""
import sys
from collections import defaultdict

from harness.runner import load


def compare(paths):
    verdicts = defaultdict(dict)          # case_id -> {run_id: verdict}
    runs = []
    for p in paths:
        evs = load(p)
        run = evs[0].run_id if evs else p
        runs.append(run)
        for e in evs:
            verdicts[e.case_id][run] = e.verdict
    rows = []
    for case, by_run in sorted(verdicts.items()):
        vs = [by_run.get(r, "MISSING") for r in runs]
        rows.append((case, vs, len(set(vs)) == 1 and "MISSING" not in vs))
    return runs, rows


def main(paths):
    runs, rows = compare(paths)
    w = max(len(c) for c, _, _ in rows) if rows else 10
    print(f"{'case':<{w}}  " + "  ".join(f"{r:<10}" for r in runs) + "  stable")
    for case, vs, ok in rows:
        print(f"{case:<{w}}  " + "  ".join(f"{v:<10}" for v in vs) + f"  {'yes' if ok else 'NO'}")
    stable = sum(ok for _, _, ok in rows)
    print(f"\nreproducibility: {stable}/{len(rows)} cases stable across {len(runs)} runs")
    return 0 if stable == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
