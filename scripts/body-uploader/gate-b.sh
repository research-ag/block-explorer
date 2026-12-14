#!/usr/bin/env bash
# gate-b.sh — Gate B (experiments/gate-a, PR #123) on the DAppNode: the fill
# of its UTXO set, the seed and the block feeder. Its own directory, pid and
# log files: it shares nothing with block_explorer's uploaders.
#
# Usage: gate-b.sh start|stop|status          the block feeder (gate-feeder.js run)
#        gate-b.sh convert DUMP               the dump to OUT (fill/) for the canister's salt and BUCKETS
#        gate-b.sh fill-start|fill-stop|fill-status   the fill's upload, in the background
#        gate-b.sh check                      the sample and the totals against the canister
#        gate-b.sh seed HEIGHT                set_tip and the headers, at the dump's height
set -euo pipefail

APP_DIR="${APP_DIR:-$HOME/gate-b}"
NODE="${NODE:-$HOME/.nvm/versions/node/v24.16.0/bin/node}"
FEEDER="$APP_DIR/dist/gate-feeder.js"
FILL="$APP_DIR/dist/gate-fill.js"
OUT="${OUT:-$APP_DIR/fill}"

# CANISTER_ID and BUCKETS, written when the canister was created.
[ -f "$APP_DIR/canister.env" ] && . "$APP_DIR/canister.env"
export CANISTER_ID="${CANISTER_ID:-}"
export BUCKETS="${BUCKETS:-140000}"
export IC_URL="${IC_URL:-https://icp0.io}"
export IDENTITY_JSON="${IDENTITY_JSON:-$HOME/body-uploader-identity.json}"
export BTC_RPC_HOST="${BTC_RPC_HOST:-127.0.0.1}"
export BTC_RPC_PORT="${BTC_RPC_PORT:-8333}"
export BTC_RPC_USER="${BTC_RPC_USER:-dappnode}"
if [ -z "${BTC_RPC_PASSWORD:-}" ]; then
  eval "$(grep -E '^export BTC_RPC_PASSWORD=' "$HOME/scripts/relay.sh" | head -1)"
fi
export BTC_RPC_PASSWORD="${BTC_RPC_PASSWORD:-}"
export CONCURRENCY="${CONCURRENCY:-3}"

need_canister() { [ -n "$CANISTER_ID" ] || { echo "CANISTER_ID is not set (APP_DIR/canister.env)"; exit 1; }; }

# The live pid of `what` (feeder or fill) if its pidfile names one running `pattern`.
live_pid() {
  local pidfile="$APP_DIR/$1.pid" pattern="$2" pid
  [ -f "$pidfile" ] || return 1
  pid=$(cat "$pidfile" 2>/dev/null) || return 1
  [ -n "${pid:-}" ] && kill -0 "$pid" 2>/dev/null || return 1
  tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -q "$pattern" || return 1
  printf '%s\n' "$pid"
}

start_bg() { # what pattern args...
  local what="$1" pattern="$2" pid; shift 2
  if pid=$(live_pid "$what" "$pattern"); then echo "Already running (pid $pid)"; exit 0; fi
  cd "$APP_DIR"
  nohup "$NODE" "$@" >>"$APP_DIR/$what.log" 2>&1 </dev/null &
  pid=$!
  printf '%s\n' "$pid" > "$APP_DIR/$what.pid"
  disown || true
  echo "Started $what (pid $pid), log $APP_DIR/$what.log"
}

stop_bg() { # what pattern
  local pid
  if pid=$(live_pid "$1" "$2"); then kill "$pid"; rm -f "$APP_DIR/$1.pid"; echo "Stopped $1 (pid $pid)";
  else echo "$1 not running"; rm -f "$APP_DIR/$1.pid"; fi
}

status_bg() {
  local pid
  if pid=$(live_pid "$1" "$2"); then echo "$1 running (pid $pid)"; else echo "$1 not running"; fi
}

case "${1:-status}" in
  start) need_canister; start_bg feeder "gate-b/dist/gate-feeder.js run" "$FEEDER" run ;;
  stop) stop_bg feeder "gate-b/dist/gate-feeder.js run" ;;
  status) status_bg feeder "gate-b/dist/gate-feeder.js run"; status_bg fill "gate-b/dist/gate-fill.js upload" ;;
  convert) [ $# -eq 2 ] || { echo "Usage: $0 convert DUMP"; exit 2; }
    exec "$NODE" --max-old-space-size=8192 "$FILL" convert "$2" "$APP_DIR/salt.hex" "$BUCKETS" "$OUT" ;;
  fill-start) need_canister; start_bg fill "gate-b/dist/gate-fill.js upload" "$FILL" upload "$OUT" ;;
  fill-stop) stop_bg fill "gate-b/dist/gate-fill.js upload" ;;
  fill-status) status_bg fill "gate-b/dist/gate-fill.js upload"; tail -3 "$APP_DIR/fill.log" 2>/dev/null || true ;;
  check) need_canister; exec "$NODE" "$FILL" check "$OUT" ;;
  seed) need_canister; [ $# -eq 2 ] || { echo "Usage: $0 seed HEIGHT"; exit 2; }
    exec "$NODE" "$FEEDER" seed "$2" ;;
  *) echo "Usage: $0 start|stop|status|convert DUMP|fill-start|fill-stop|fill-status|check|seed HEIGHT"; exit 2 ;;
esac
