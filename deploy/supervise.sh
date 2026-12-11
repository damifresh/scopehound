#!/bin/sh
# Single-container supervisor for the SCOPEHOUND demo on Render
# (and for `docker run` locally). Brings up three background processes in
# dependency order and exec's the dashboard in the foreground so that
# Render's /healthz probe lands on a real PID.
#
#   :8080  dashboard   (public; UI + /api proxies)
#   :8081  vulnerable fixture  (loopback)
#   :8082  scanner control plane (loopback)
#   :8083  patched sibling  (loopback; negative-control target)
#
# Each background process is written to a PID file under /tmp/scopehound-render
# so Render's status endpoint and a future status API can report liveness
# without having to scan /proc.
set -u

DATA_DIR="${DATA_DIR:-/tmp/scopehound-render}"
mkdir -p "$DATA_DIR/logs"

log() { echo "[supervise] $*"; }
pidfile() { echo "$DATA_DIR/logs/$1.pid"; }

wait_health() {
  name=$1
  url=$2
  i=0
  while [ $i -lt 30 ]; do
    if curl -fsS "$url" >/dev/null 2>&1; then
      log "$name healthy at $url"
      return 0
    fi
    i=$((i+1))
    sleep 1
  done
  log "$name failed to become healthy (last=; tried 30x)"
  return 1
}

cleanup() {
  log "shutting down"
  for f in "$DATA_DIR"/logs/*.pid; do
    [ -f "$f" ] || continue
    p=$(cat "$f")
    kill "$p" 2>/dev/null || true
  done
  exit 0
}
trap cleanup INT TERM

# ---------------------------------------------------------------------------
# 1. Vulnerable fixture (:8081) — the target the Tester probes.
#
# The fixtures live in /opt/scopehound/fixture as a Python package. Uvicorn
# is run with CWD=/opt/scopehound so "fixture.app" resolves identically to
# how the image was built.
# ---------------------------------------------------------------------------
cd /opt/scopehound
python -m uvicorn fixture.app:app --host 127.0.0.1 --port 8081 \
  > "$DATA_DIR/logs/fixture.log" 2>&1 &
echo $! > "$(pidfile fixture)"
log "fixture pid=$(cat $(pidfile fixture))"

wait_health "fixture" "http://127.0.0.1:8081/healthz" || exit 1

# ---------------------------------------------------------------------------
# 2. Patched sibling (:8083) — the Verifier's negative-control surface.
#    It is an operator-owned fixture, not an external target, but it
#    still goes through the same governed egress path as the vulnerable
#    one, so the negative control is meaningful rather than assumed.
# ---------------------------------------------------------------------------
python -m uvicorn fixture.app_patched:app --host 127.0.0.1 --port 8083 \
  > "$DATA_DIR/logs/fixture-patched.log" 2>&1 &
echo $! > "$(pidfile fixture-patched)"
log "patched fixture pid=$(cat $(pidfile fixture-patched))"

wait_health "patched fixture" "http://127.0.0.1:8083/healthz" || exit 1

# ---------------------------------------------------------------------------
# 3. Scanner control plane (:8082) — owns the ledger, orchestrates agents.
# ---------------------------------------------------------------------------
DATA_DIR="$DATA_DIR" \
FIXTURE_BASE="http://127.0.0.1:8081" \
PATCHED_BASE="http://127.0.0.1:8083" \
PORT=8082 \
scanner > "$DATA_DIR/logs/scanner.log" 2>&1 &
echo $! > "$(pidfile scanner)"
log "scanner pid=$(cat $(pidfile scanner))"

wait_health "scanner" "http://127.0.0.1:8082/healthz" || exit 1

# ---------------------------------------------------------------------------
# 4. Dashboard (:8080) — public; foreground, so the container stays alive
#    and Render's health probe reaches it. The dashboard also proxies the
#    scanner's /run, /status, /ledger, /ledger/verify, and /report to the
#    review audience (nothing secret is exposed: the ledger is public by
#    design — it's the point of the demo).
# ---------------------------------------------------------------------------
log "starting dashboard (foreground)"
exec dashboard