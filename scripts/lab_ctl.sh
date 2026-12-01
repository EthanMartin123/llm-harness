#!/usr/bin/env bash
# Start/stop/restart the lab in the background, tracked by a PID file.
#   scripts/lab_ctl.sh start|stop|restart|status
# Restarting also kills any runaway generation: Ollama aborts a request when the lab's connection
# to it closes. Env (e.g. HARDENED=1) is passed through to uvicorn; .env still supplies defaults.
set -euo pipefail
cd "$(dirname "$0")/.."
PIDFILE=results/.lab.pid
LOG=${LAB_LOG:-results/lab_server.log}
mkdir -p results

stop() {
  if [[ -f $PIDFILE ]] && kill -0 "$(cat $PIDFILE)" 2>/dev/null; then
    pid=$(cat $PIDFILE)
    kill "$pid"
    for _ in $(seq 1 10); do kill -0 "$pid" 2>/dev/null || break; sleep 0.5; done
    # uvicorn's graceful shutdown waits for in-flight requests, including a runaway generation.
    # SIGKILL drops the lab's connection to Ollama, which makes Ollama abort that generation.
    kill -0 "$pid" 2>/dev/null && kill -9 "$pid"
  fi
  if curl -sf -m 2 localhost:8000/health >/dev/null; then
    echo "port 8000 still answering after stop (a lab not started by this script?)" >&2; return 1
  fi
  rm -f $PIDFILE
}

start() {
  # D8: the hardened lab runs from .venv-hardened, installed from the hash-pinned
  # requirements-hardened.lock (pip install --require-hashes). The baseline keeps .venv.
  local venv=.venv
  if [[ "${HARDENED:-$(grep -s '^HARDENED=' .env | cut -d= -f2)}" == "1" ]]; then
    venv=.venv-hardened
    [[ -x $venv/bin/uvicorn ]] || { echo "missing $venv: see requirements-hardened.txt" >&2; return 1; }
  fi
  $venv/bin/uvicorn lab.main:app --host 127.0.0.1 --port 8000 >>"$LOG" 2>&1 &
  echo $! > $PIDFILE
  for _ in $(seq 1 40); do
    curl -sf -m 2 localhost:8000/health && { echo; return 0; }; sleep 0.5
  done
  echo "lab did not come up; see $LOG" >&2; return 1
}

case "${1:-}" in
  start) start ;;
  stop) stop ;;
  restart) stop; start ;;
  status) curl -sf -m 2 localhost:8000/health && echo || echo "down" ;;
  *) echo "usage: $0 start|stop|restart|status" >&2; exit 2 ;;
esac
