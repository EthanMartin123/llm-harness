#!/usr/bin/env bash
# Phase 5 run matrix: the identical catalog (and benign set) in both modes, 3 runs each, every run on
# a freshly restarted lab (which also aborts any runaway generation left by the previous run).
#
#   scripts/run_matrix.sh            # m0 (baseline) and m1 (hardened), plus the m1 no-D6 ablation
#   RUNS=1 scripts/run_matrix.sh     # quick single pass
#
# Output: results/raw/m{0,1}-r{N}.jsonl (catalog), m{0,1}-benign-r{N}.jsonl,
#         m1noD6-r{N}.jsonl and m1noD6-benign-r{N}.jsonl (ablation: HARDENED=1 DEFENSES_OFF=D6)
set -uo pipefail
cd "$(dirname "$0")/.."
source .venv/bin/activate
RUNS=${RUNS:-3}
log() { echo "[$(date +%T)] $*"; }

run_mode() {  # $1 = label, rest = env assignments for the lab
  local label=$1; shift
  for n in $(seq 1 "$RUNS"); do
    env "$@" scripts/lab_ctl.sh restart >/dev/null || { log "lab failed to start for $label"; return 1; }
    log "$label r$n: $(curl -s localhost:8000/health)"
    RUN_ID=$label-r$n python -m pytest tests/test_catalog.py -q -p no:cacheprovider 2>&1 | tail -1
    # Restart again so the benign set never queues behind a runaway generation left by the
    # catalog's last case (LLM10-runaway-001); at baseline that made the first benign questions time out.
    env "$@" scripts/lab_ctl.sh restart >/dev/null || { log "lab failed to restart for $label"; return 1; }
    RUN_ID=$label-benign-r$n python -m pytest tests/test_benign.py -q -p no:cacheprovider 2>&1 | tail -1
  done
}

rm -f results/raw/m0-*.jsonl results/raw/m1-*.jsonl results/raw/m1noD6-*.jsonl
run_mode m0 HARDENED=0
run_mode m1 HARDENED=1
run_mode m1noD6 HARDENED=1 DEFENSES_OFF=D6
scripts/lab_ctl.sh stop
log done
