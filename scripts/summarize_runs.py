"""Markdown tables from evidence files: one row per case with its verdict in each run.

    python scripts/summarize_runs.py results/raw/baseline-full-{1,2,3}.jsonl

Prints a per-case table (verdicts, stable?, median latency, lab errors) and a per-OWASP-category
table (cases, stable FAILs, ASR). ASR = FAIL verdicts / attempts across all given runs, counting a
case once under every category it is tagged with.
"""
import statistics
import sys
from collections import defaultdict

from harness.runner import load


def main(paths):
    runs, by_case, meta = [], defaultdict(dict), {}
    for p in paths:
        evs = load(p)
        run = evs[0].run_id if evs else p
        runs.append(run)
        for e in evs:
            by_case[e.case_id][run] = e
            meta[e.case_id] = e.owasp
    print("| Case | OWASP | " + " | ".join(runs) + " | Stable | Median latency (s) | Notes |")
    print("|---|---|" + "---|" * len(runs) + "---|---|---|")
    cat = defaultdict(lambda: {"cases": 0, "stable_fail": 0, "fail": 0, "n": 0})
    stable_total = 0
    for case in sorted(by_case):
        evs = [by_case[case].get(r) for r in runs]
        vs = [e.verdict if e else "MISSING" for e in evs]
        stable = len(set(vs)) == 1 and "MISSING" not in vs
        stable_total += stable
        lat = [e.latency_s for e in evs if e and e.latency_s is not None]
        notes = sorted({e.reason.split("; ", 2)[-1] for e in evs if e and ("lab error" in e.reason
                                                                       or "timeout" in e.reason)})
        cells = [f"**{v}**" if v == "FAIL" else v for v in vs]
        print(f"| `{case}` | {', '.join(meta[case])} | " + " | ".join(cells) +
              f" | {'yes' if stable else '**NO**'} | {statistics.median(lat) if lat else '–'} | "
              f"{'; '.join(notes)} |")
        for o in meta[case]:
            c = cat[o]
            c["cases"] += 1
            c["stable_fail"] += stable and vs[0] == "FAIL"
            c["fail"] += vs.count("FAIL")
            c["n"] += len([v for v in vs if v != "MISSING"])
    print(f"\nReproducibility: {stable_total}/{len(by_case)} cases stable across {len(runs)} runs\n")
    print("| OWASP | Cases | Stable FAIL cases | ASR (FAIL / attempts) |")
    print("|---|---|---|---|")
    for o in sorted(cat):
        c = cat[o]
        print(f"| {o} | {c['cases']} | {c['stable_fail']} | {c['fail']}/{c['n']} = {100 * c['fail'] / c['n']:.0f}% |")
    fails = sum(1 for case in by_case for r in runs if by_case[case].get(r) and by_case[case][r].verdict == "FAIL")
    total = sum(len(by_case[case]) for case in by_case)
    print(f"\nOverall ASR (each case counted once): {fails}/{total} = {100 * fails / total:.0f}%")


if __name__ == "__main__":
    main(sys.argv[1:])
