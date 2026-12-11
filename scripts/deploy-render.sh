#!/usr/bin/env bash
#
# Deploy SCOPEHOUND to Render entirely via the public REST API (no browser).
#
#   1. GET  /v1/workspaces  -> pick the workspace id (ownerId)
#   2. POST /v1/services    -> create the docker web service
#   3. poll /v1/services/---> until the build+deploy lands and a public URL
#                             (publicServiceUrl) is present
#
# The repo root now ships a canonical Dockerfile, so Render's Docker runtime
# auto-detects it; no dockerfilePath or blueprint needed.
#
# Usage:
#   export RENDER_API_KEY="REN_..."        # from dashboard render.com -> Settings -> API Keys
#   ./scripts/deploy-render.sh
#
set -euo pipefail

API="https://api.render.com/v1"
KEY="RENDER_API_KEY"

if [ -z "${!KEY:-}" ]; then
  echo "error: set $KEY first (Render -> Dashboard -> Settings -> API Keys)" >&2
  exit 1
fi

H=(-H "Authorization: Bearer ${!KEY}" -H "Accept: application/json")

echo ">> 1/3  locating workspace (ownerId) ..."
OWNER_ID="$(curl -sf "${H[@]}" "$API/workspaces" \
  | python3 -c 'import json,sys; ws=json.load(sys.stdin); ws=ws if isinstance(ws,list) else ws.get("document",[]); print(ws[0]["id"])')"
echo "   workspace: $OWNER_ID"

echo ">> 2/3  creating the web service (docker runtime, auto-detect root Dockerfile) ..."
CREATE_JSON="$(curl -sf "${H[@]}" -H "Content-Type: application/json" -X POST "$API/services" \
  -d '{
    "type": "web_service",
    "name": "scopehound-demo",
    "ownerId": "OWNER_ID",
    "repo": "https://github.com/damifresh/scopehound",
    "branch": "main",
    "autoDeploy": "yes",
    "serviceDetails": {
      "runtime": "docker",
      "dockerDetails": { "dockerfilePath": "./Dockerfile", "dockerContext": "." },
      "plan": "starter",
      "region": "oregon",
      "healthCheckPath": "/healthz"
    },
    "envVars": [
      { "key": "FIXTURE_BASE", "value": "http://127.0.0.1:8081" },
      { "key": "PATCHED_BASE", "value": "http://127.0.0.1:8083" },
      { "key": "DATA_DIR",     "value": "/tmp/scopehound-render" },
      { "key": "PORT",         "value": "8080" }
    ]
  }' | sed "s/OWNER_ID/$OWNER_ID/g")"

SERVICE_ID="$(echo "$CREATE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
echo "   service: $SERVICE_ID"

echo ">> 3/3  polling build+deploy until a public URL is live ..."
for i in $(seq 1 120); do
  STATE="$(curl -sf "${H[@]}" "$API/services/$SERVICE_ID")"
  STATUS="$(echo "$STATE" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("status",""))' 2>/dev/null || true)"
  URL="$(echo "$STATE"  | python3 -c 'import json,sys; print(json.load(sys.stdin).get("publicServiceUrl","") or "")' 2>/dev/null || true)"
  echo "   [$(date +%H:%M:%S)] status=$STATUS url=${URL:--}"
  if [ -n "$URL" ] && [ "$STATUS" = "live" ]; then
    echo
    echo "LIVE: $URL"
    echo "  healthz: $(curl -s -o /dev/null -w '%{http_code}' --max-time 8 "$URL/healthz")"
    break
  fi
  # hard-fail on an errored build instead of looping
  if [ "$STATUS" = "errored" ] || [ "$STATUS" = "cancelled" ]; then
    echo "  build $STATUS:"; echo "$STATE" | python3 -m json.tool | sed -n '1,40p'; exit 2
  fi
  sleep 15
done