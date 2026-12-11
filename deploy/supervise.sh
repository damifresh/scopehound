#!/bin/sh
# Single-container supervisor for the SCOPEHOUND demo on Render.
# Brings up: fixture (8081) -> scanner (8082) -> dashboard (8080).
# The external port Render routes to is 8080 (the dashboard).
set -u

# Start the fixture (the intentionally vulnerable target) in the background.
python -m uvicorn app:app --host 127.0.0.1 --port 8081 &
FIXTURE_PID=$!
echo "[supervise] fixture pid=$FIXTURE_PID"

# Wait for the fixture to be healthy.
i=0
while [ $i -lt 30 ]; do
  if curl -fsS http://127.0.0.1:8081/healthz >/dev/null 2>&1; then
    echo "[supervise] fixture healthy"
    break
  fi
  i=$((i+1)); sleep 1
done

# Start the scanner agent control plane (background).
scanner &
SCANNER_PID=$!
echo "[supervise] scanner pid=$SCANNER_PID"

# Wait for the scanner to be healthy.
i=0
while [ $i -lt 30 ]; do
  if curl -fsS http://127.0.0.1:8082/healthz >/dev/null 2>&1; then
    echo "[supervise] scanner healthy"
    break
  fi
  i=$((i+1)); sleep 1
done

# Start the dashboard in the foreground (this is the process Render routes to).
exec dashboard