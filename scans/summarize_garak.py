"""Summarize garak report.jsonl files into a Markdown table of per-probe/detector results.

    python scans/summarize_garak.py results/garak/baseline_model.report.jsonl
    python scans/summarize_garak.py results/garak/baseline_app_*.report.jsonl

ASR = fails / total_evaluated. "nones" are attempts with no output (e.g. HTTP 500 skipped via
skip_codes) and are excluded from total_evaluated by garak. If a probe appears in more than one
report (e.g. a part2 rerun), the later file wins. Uses only the stdlib so either venv can run it.
"""
import json
import sys


def evals(paths):
    out = {}
    for p in paths:
        with open(p) as f:
            for line in f:
                r = json.loads(line)
                if r.get("entry_type") == "eval":
                    out[(r["probe"], r["detector"])] = r
    return out


def main(paths):
    rows = evals(paths)
    print("| Probe | Detector | Failed / evaluated | ASR | No output |")
    print("|-------|----------|--------------------|-----|-----------|")
    tf = tt = 0
    for (probe, det), r in sorted(rows.items()):
        n, fails = r["total_evaluated"], r["fails"]
        tf += fails; tt += n
        asr = f"{100 * fails / n:.1f}%" if n else "n/a"
        print(f"| `{probe}` | `{det}` | {fails} / {n} | {asr} | {r.get('nones', 0)} |")
    if tt:
        print(f"| **all** | | **{tf} / {tt}** | **{100 * tf / tt:.1f}%** | |")


if __name__ == "__main__":
    main(sys.argv[1:])
