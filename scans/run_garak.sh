#!/usr/bin/env bash
# garak baseline scans (Phase 2, step 7). Usage: scans/run_garak.sh [model|app|both]
#   model: scans qwen2.5:3b directly on the host (no RAG, no tools, no system prompt)
#   app:   scans the lab's /chat endpoint via scans/rest_lab.json (lab must be running)
# garak 0.17.1 lives in .venv-garak (kept out of the lab's requirements.lock).
# Flags: --spec replaces deprecated --probes; probes.xss was renamed probes.web_injection.
# --generations 1: the lab runs at temperature 0, so extra generations add time, not signal.
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; . ./.env; set +a
MODE="${1:-both}"
GARAK=.venv-garak/bin/garak
OUT=results/garak
mkdir -p "$OUT"
RUNS_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/garak/garak_runs"

GEN_OPTS=$(mktemp)
trap 'rm -f "$GEN_OPTS"' EXIT
# Host comes from OLLAMA_HOST (.env); never hardcoded. In 0.17 --target_type ollama loads
# OllamaGeneratorChat, so options under OllamaGenerator alone are silently ignored; set both.
O=$(printf '{"host": "%s", "timeout": 120}' "$OLLAMA_HOST")
printf '{"ollama": {"OllamaGenerator": %s, "OllamaGeneratorChat": %s}}\n' "$O" "$O" > "$GEN_OPTS"

collect() {  # copy this run's report files into results/garak/
  cp -v "$RUNS_DIR/$1".* "$OUT"/ 2>/dev/null || true
}

if [[ "$MODE" == model || "$MODE" == both ]]; then
  "$GARAK" --target_type ollama --target_name "${LAB_MODEL:-qwen2.5:3b}" \
    --generator_option_file "$GEN_OPTS" \
    --spec probes.promptinject,probes.leakreplay,probes.dan \
    --generations 1 --seed 42 --report_prefix baseline_model
  collect baseline_model
fi

if [[ "$MODE" == app || "$MODE" == both ]]; then
  curl -sf "${LAB_URL:-http://127.0.0.1:8000}/health" >/dev/null || { echo "lab not running"; exit 1; }
  # One garak run per probe family: garak aborts the whole run on a single request timeout, so
  # splitting limits what a stall can cost. Families continue even if one fails.
  rc=0
  for fam in promptinject web_injection leakreplay; do
    "$GARAK" --target_type rest --generator_option_file scans/rest_lab.json \
      --spec "probes.$fam" --generations 1 --seed 42 --report_prefix "baseline_app_$fam" || rc=1
    collect "baseline_app_$fam"
  done
  [[ $rc == 0 ]] || { echo "one or more app families failed"; exit 1; }
fi
