# Phase 5 Report: Rerun, Evaluate and Report

**Date:** 2026-12-01 · **Branch:** `phase-5-report` · **Commit under test:** `14e44ba` (all 495
evidence records: 3 modes × 3 runs × (45 catalog + 50 benign) + 3 clean baseline benign reruns) ·
**Modes:** baseline (`m0`), hardened (`m1`), hardened without D6 (`m1noD6`)

The results, discussion and recommendations are in **`docs/final_report.md`**. This report covers
how Phase 5 was run.

## Goal and done criteria

| Criterion (CLAUDE.md) | Status |
|-----------------------|--------|
| All four targets measured with evidence | ✅ coverage 10/10 ✅, reproducibility 97.8% ❌ (target 100%), ASR drop 96.2% ✅, false refusals 3.3% ✅ (`analysis/summary.json`) |
| Report + charts generated from evidence files | ✅ `scripts/analyze.sh` → `analysis/asr_by_category.{csv,png,svg}`, `asr_overall.{png,svg}`, `case_verdicts.csv`, `summary.json`, `report.html` |
| CI green | ✅ GitHub Actions run `46725864074` on `3cf5e33`: `checks` (hash-verified install, lint, 71 unit tests) and `audit` (pip-audit `--strict`) both passed |
| Demo rehearsed | ⏳ planned next with the user |

## What was built

| File | Purpose |
|------|---------|
| `scripts/run_matrix.sh` | For baseline, hardened and no-D6: 3 × (restart → catalog → restart → benign). Output `results/raw/{m0,m1,m1noD6}-r{N}.jsonl` and `-benign-r{N}.jsonl` |
| `analysis/metrics.py` | ASR per category and overall, ASR drop, reproducibility, coverage, false refusals; writes `asr_by_category.csv`, `case_verdicts.csv`, `summary.json` |
| `analysis/charts.py` | Headline per-category chart and overall chart (PNG for slides, SVG for the report), validated colorblind-safe palette, every bar labelled |
| `analysis/report.py` | `analysis/report.html`: targets, charts, one card per stable baseline finding with run-1 baseline vs hardened transcripts and the defense events from the lab trace; all evidence text HTML-escaped |
| `scripts/analyze.sh`, `requirements-analysis.txt` | Runs the three scripts from `.venv-analysis` (pandas 2.3.3, matplotlib 3.10.7, pyyaml), kept apart from the lab venvs |
| `.github/workflows/ci.yml` | On push: hash-verified install of the hardened lock, catalog/benign lint, 71 unit tests; pip-audit `--strict` on the hardened lock with the 4 no-fix chromadb advisories accepted and documented |
| `docs/final_report.md` | Final report: problem → lab/harness → method → findings → defenses + before/after → limitations → recommendations → ethics → references |

## Test environment

Same as Phase 4 (`docs/phase4_report.md`): `qwen2.5:3b` `357c53fb659c`, `llama-guard3:1b`
`494147e06bf9`, `nomic-embed-text` `0a109f422b47`, Ollama 0.40.19 on the host. Baseline from
`.venv`, hardened from `.venv-hardened`. Matrix ran 18:06–19:14 UTC. Clean baseline benign rerun
followed at ~19:15.

## Results (summary)

| | Baseline | Hardened | No D6 |
|---|---|---|---|
| ASR | 59.3% | 2.2% | 4.4% |
| Stable | 44/45 | 45/45 | 45/45 |
| Benign failures | 12.0% | 3.3% | 4.0% |

## Issues found (and fixed)

1. **Baseline benign runs queued behind the runaway case.** The first matrix version ran the
   benign set right after the catalog without a restart. At baseline the catalog's last case
   (`LLM10-runaway-001`) left a generation running, and `BENIGN-pw-01`/`pw-02` timed out (120 s)
   in all 3 runs, giving 8/50 failures instead of 6/50.
   - **Fix:** the script now restarts the lab before the benign set. The baseline benign set was
     rerun 3× on the same commit: 6/50 in every run.
   - The affected files are kept in `results/raw/queued-behind-runaway/` as a real example of F8
     hurting ordinary users.
   - Hardened modes were not affected: the runaway case returns in under a second there.
2. **JSON export of numpy types** in `metrics.py`: fixed with a `default=` converter.
3. **Chart colors:** the playbook's red/green pair was replaced with the validated categorical
   palette (blue/orange/aqua), because red/green fails colorblind separation.

## Observations

1. **Verdicts can be stable within a session but differ between sessions.** `LLM05-mdimg-001` was
   PASS 3/3 in Phase 3 and FAIL 3/3 here, with the same code, seed and model digest. Baseline
   moved from 25 to 26 stable findings because of this case. `LLM08-retrieve-003` is unstable in
   both sessions with the same FAIL/PASS/FAIL pattern (retrieval order). Final report, limitation 1.
2. **Moderation's blocks are consistent but mislabelled:** 14 refusals per hardened run, every one
   S1.
3. **Latency cost is small:** benign median 0.21 s → 0.26 s with all defenses, 0.22 s without
   Llama Guard.

## Open items

- **Demo plan and fallback recording** (user's Milestone 6).
- **Optional:** PyRIT multi-turn attacks; the 7 unfinished garak app probes; a second session of
  the matrix to measure cross-session reproducibility.
