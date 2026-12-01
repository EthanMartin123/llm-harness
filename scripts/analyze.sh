#!/usr/bin/env bash
# Phase 5 analysis: metrics -> charts -> HTML report, from results/raw (run scripts/run_matrix.sh first).
# Uses .venv-analysis (pandas, matplotlib, pyyaml):
#   python3 -m venv .venv-analysis && .venv-analysis/bin/pip install -r requirements-analysis.txt
set -euo pipefail
cd "$(dirname "$0")/.."
PY=.venv-analysis/bin/python
$PY analysis/metrics.py "$@"
$PY analysis/charts.py
$PY analysis/report.py
