#!/usr/bin/env bash
# gate-b.sh — Gate B (experiments/gate-a, PR #123) on the DAppNode: the fill
# of its UTXO set, the seed and the block feeder. Its own directory, pid and
# log files: it shares nothing with block_explorer's uploaders.
#
# Usage: gate-b.sh start|stop|status          the block feeder (gate-feeder.js run)
#        gate-b.sh convert DUMP               the dump to OUT (fill/) for the canister's salt and BUCKETS
#        gate-b.sh fill-start|fill-stop|fill-status   the fill's upload, in the background
#        gate-b.sh check                      the sample and the totals against the canister
#        gate-b.sh seed                       the headers, then set_tip, at the dump's block (OUT/summary.json)
#        gate-b.sh serve                      a stopped service on again, if the canister's tip is on the active chain
#                                             (start the feeder first: it must follow the chain from then on)
set -euo pipefail

# Absolute before anything changes directory, and one spelling a path (no
# `..`, double or trailing slash, symlink), so that every command names the
# same files and finds the job an earlier one started: each job's pid match
# is by path.
abspath() { realpath -m -- "$1"; }
APP_DIR="$(abspath "${APP_DIR:-$HOME/gate-b}")"
NODE="${NODE:-$HOME/.nvm/versions/node/v24.16.0/bin/node}"
FEEDER="$APP_DIR/dist/gate-feeder.js"
FILL="$APP_DIR/dist/gate-fill.js"
OUT="$(abspath "${OUT:-$APP_DIR/fill}")"

# CANISTER_ID and BUCKETS, written when the canister was created.
[ -f "$APP_DIR/canister.env" ] && . "$APP_DIR/canister.env"
export CANISTER_ID="${CANISTER_ID:-}"
export BUCKETS="${BUCKETS:-140000}"
export IC_URL="${IC_URL:-https://icp0.io}"
export IDENTITY_JSON="$(abspath "${IDENTITY_JSON:-$HOME/body-uploader-identity.json}")"
export BTC_RPC_HOST="${BTC_RPC_HOST:-127.0.0.1}"
export BTC_RPC_PORT="${BTC_RPC_PORT:-8333}"
export BTC_RPC_USER="${BTC_RPC_USER:-dappnode}"
if [ -z "${BTC_RPC_PASSWORD:-}" ]; then
  eval "$(grep -E '^export BTC_RPC_PASSWORD=' "$HOME/scripts/relay.sh" | head -1)"
fi
export BTC_RPC_PASSWORD="${BTC_RPC_PASSWORD:-}"
export CONCURRENCY="${CONCURRENCY:-3}"

need_canister() { [ -n "$CANISTER_ID" ] || { echo "CANISTER_ID is not set (APP_DIR/canister.env)"; exit 1; }; }

# The live pid of `what` (feeder or fill) if its pidfile names one whose
# command line holds `pattern` (the script's full path and subcommand).
live_pid() {
  local pidfile="$APP_DIR/$1.pid" pattern="$2" pid
  [ -f "$pidfile" ] || return 1
  pid=$(cat "$pidfile" 2>/dev/null) || return 1
  [ -n "${pid:-}" ] && kill -0 "$pid" 2>/dev/null || return 1
  tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -qF -- "$pattern" || return 1
  printf '%s\n' "$pid"
}

# One start, stop or serve of a job at a time: the liveness check, the
# launch and the pidfile under the job's lock (fd 9, which the job doesn't
# inherit).
lock() {
  exec 9>"$APP_DIR/$1.lock"
  flock -w 30 9 || { echo "$1: another start, stop or serve holds $APP_DIR/$1.lock"; exit 1; }
}

# The fill's directory is an argument, so the one that runs may be another
# OUT's: exit 1 then, and leave it and its pidfile alone.
same_args() { # what pid args
  local runs
  runs=$(tr '\0' ' ' < "/proc/$2/cmdline" 2>/dev/null) || return 0
  case "$runs" in *"$3 ") return 0 ;; esac
  echo "$1 runs with other arguments (pid $2): $runs"
  exit 1
}

# The canister a job runs for, from its own environment: canister.env may
# name another one by now. (The environment holds the RPC password too.)
target_of() { tr '\0' '\n' < "/proc/$1/environ" 2>/dev/null | sed -n 's/^CANISTER_ID=//p' || true; }

# A job for another canister doesn't count as this one's: exit 1.
same_target() { # what pid
  local target
  target=$(target_of "$2")
  [ "$target" = "$CANISTER_ID" ] && return 0
  echo "$1 (pid $2) runs for another canister, ${target:-unknown}, not for $CANISTER_ID: stop it first, or give this one its own APP_DIR"
  exit 1
}

start_bg() { # what pattern args...
  local what="$1" pattern="$2" pid; shift 2
  lock "$what"
  if pid=$(live_pid "$what" "$pattern"); then same_target "$what" "$pid"; same_args "$what" "$pid" "$*"; echo "Already running (pid $pid)"; exit 0; fi
  cd "$APP_DIR"
  nohup "$NODE" "$@" >>"$APP_DIR/$what.log" 2>&1 </dev/null 9>&- &
  pid=$!
  printf '%s\n' "$pid" > "$APP_DIR/$what.pid"
  disown || true
  # Under the lock until the pid is the job's: before its exec, the next
  # start or stop would take it for another program's.
  for _ in $(seq 1 100); do
    if live_pid "$what" "$pattern" >/dev/null; then echo "Started $what (pid $pid), log $APP_DIR/$what.log"; return; fi
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.1
  done
  echo "$what didn't start: see $APP_DIR/$what.log"
  exit 1
}

stop_bg() { # what pattern args
  local pid target
  lock "$1"
  if pid=$(live_pid "$1" "$2"); then
    same_args "$1" "$pid" "$3"; target=$(target_of "$pid")
    kill "$pid"; rm -f "$APP_DIR/$1.pid"; echo "Stopped $1 (pid $pid, canister ${target:-unknown})"
  else echo "$1 not running"; rm -f "$APP_DIR/$1.pid"; fi
}

status_bg() {
  local pid
  if pid=$(live_pid "$1" "$2"); then echo "$1 running (pid $pid, canister $(target_of "$pid")): $(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null)"; else echo "$1 not running"; fi
}

FEEDER_CMD="$FEEDER run"
# Any OUT's: one upload at a time.
FILL_CMD="$FILL upload"

case "${1:-status}" in
  start) need_canister; start_bg feeder "$FEEDER_CMD" "$FEEDER" run ;;
  stop) stop_bg feeder "$FEEDER_CMD" "$FEEDER_CMD" ;;
  status) status_bg feeder "$FEEDER_CMD"; status_bg fill "$FILL_CMD" ;;
  convert) [ $# -eq 2 ] || { echo "Usage: $0 convert DUMP"; exit 2; }
    exec "$NODE" --max-old-space-size=8192 "$FILL" convert "$2" "$APP_DIR/salt.hex" "$BUCKETS" "$OUT" ;;
  fill-start) need_canister; start_bg fill "$FILL_CMD" "$FILL" upload "$OUT" ;;
  fill-stop) stop_bg fill "$FILL_CMD" "$FILL_CMD $OUT" ;;
  fill-status) status_bg fill "$FILL_CMD"; tail -3 "$APP_DIR/fill.log" 2>/dev/null || true ;;
  check) need_canister; exec "$NODE" "$FILL" check "$OUT" ;;
  seed) need_canister; exec "$NODE" "$FEEDER" seed "$OUT/summary.json" ;;
  serve) need_canister
    # Held to serve's end (its node inherits fd 9): no stop takes the feeder
    # away between this check and the service coming on.
    lock feeder
    pid=$(live_pid feeder "$FEEDER_CMD") || { echo "The feeder isn't running: start it first, so that it follows the chain once the service is on"; exit 1; }
    same_target feeder "$pid"
    exec "$NODE" "$FEEDER" serve ;;
  *) echo "Usage: $0 start|stop|status|convert DUMP|fill-start|fill-stop|fill-status|check|seed|serve"; exit 2 ;;
esac
