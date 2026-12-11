# QUICKSTART

Build and run SCOPEHOUND from scratch. No cloud, no LLM keys, no database —
the entire system is one container (or four local processes) and a hash-chained
JSONL file on disk.

Final port map:

| Port  | What                                   | Visibility          |
|-------|----------------------------------------|---------------------|
| 8080  | dashboard (UI + `/api/*` proxies)      | public (Render Expose / localhost) |
| 8081  | vulnerable fixture (the scan target)   | loopback only       |
| 8082  | scanner control plane                  | loopback only       |
| 8083  | patched sibling (negative-control target) | loopback only     |

The scanned targets are `127.0.0.1` by design: the fixture runs in the same
container as the scanner, so every claim's surface address is a loopback
address — nothing the demo probes ever leaves the box. That is the whole
point of the governance demo: see it live-block an out-of-scope probe at
`127.0.0.1:9` before any byte is sent.

## 0. Prerequisites

- Docker + Docker Compose (v2) **or** Go 1.23+ and Python 3.9+ (any one of
  them; not both required).
- No API keys. The agents are deterministic by design — the "LLM" step is a
  scripted policy the Verifier can always reproduce, which is exactly what
  makes the chain auditable. (An LLM is pluggable later; the demo doesn't
  depend on one.)

## 1. Clone

```bash
git clone <your-repo-url> scopehound
cd scopehound
```

## 2. Local demo (Docker — recommended)

```bash
docker compose up --build
# → http://127.0.0.1:8080
```

`docker-compose.yml` uses the **same single Dockerfile as Render**
(`deploy/Dockerfile.render`), so what you run locally is byte-for-byte the
same artifact that the judge will open at the Render URL.

On the dashboard:

1. Click **Run SCOPEHOUND**.
2. Watch recon → test → verify → report in real time.
3. Press **Verify chain** — the dashboard re-hashes the entire ledger via
   `Replay()` and shows root/tip hash + per-entry digest check.
4. Open **Blocked actions** — the live firehose of every probe the scope
   governor refused (exactly one per run: the OOS beacon at
   `127.0.0.1:9/beacon`, refused pre-egress).
5. Open the claim table: 7 `Validated` + 1 `False Positive`.

A full run completes in a few seconds and re-produces the same outcome every
time: concordance **7/8 = 0.875**, 26-entry chain, `chain ok: true`.

## 2b. Run without Docker (bare-metal, four processes)

```bash
# 1. Vulnerable fixture on :8081
cd zyrelyx2026
python3 -m uvicorn fixtures.app:app --host 127.0.0.1 --port 8081 &

# 2. Patched sibling on :8083 (the negative-control target)
python3 -m uvicorn fixtures.app_patched:app --host 127.0.0.1 --port 8083 &
wait  # or just wait for both /healthz

# 3. Scanner (control plane) on :8082 — owns the ledger at ./scopehound-ledger.jsonl
DATA_DIR=/tmp/scopehound PORT=8082 \
FIXTURE_BASE=http://127.0.0.1:8081 PATCHED_BASE=http://127.0.0.1:8083 \
  go run ./scopehound/cmd/scanner &

# 4. Dashboard on :8080 (proxies to scanner :8082)
SCANNER_URL=http://127.0.0.1:8082 go run ./scopehound/cmd/dashboard
```

Fixture requires `fastapi` + `uvicorn` (`python3 -m pip install fastapi uvicorn`).
Go module: `scopehound/go.mod` — zero external deps (stdlib only), so
`go run` works with no `go mod download`.

## 3. Trigger a run from the command line (no browser)

```bash
curl -X POST http://127.0.0.1:8082/run          # 202 {run, status:"running"}
sleep 12
curl -s http://127.0.0.1:8082/status | python3 -m json.tool | head
curl -s http://127.0.0.1:8082/ledger/verify     # {ok, entries, root_hash, tip_hash}
curl -s http://127.0.0.1:8082/ledger | jq '.entries[] | select(.kind=="blocked")'
```

On the public Render URL the same flow is at
`/api/replay` (POST) and `/api/status` (GET), proxied by the dashboard.

## 4. Verify the build (integrity proof)

```bash
curl -s http://127.0.0.1:8082/ledger/verify
# {
#   "entries": 26,
#   "ok": true,
#   "prev_mismatch_at": 0,
#   "root_hash": "…64-hex…",
#   "tip_hash": "…64-hex…"
# }
```

`ok:true` means `Replay()` re-read every JSONL line, re-computed the SHA-256
digest of each entry's canonical payload, and verified every `prev_hash`
link against the recomputed chain. Tamper with any single byte of the
ledger file and this flips to `ok:false` at the offending `seq` — which is
why the demo's "Verify chain" button is a real cryptographic check, not a
log-tail.

Unit tests:

```bash
cd scopehound
go vet ./... && go test ./...
# governance ok (4-rule precedence matrix), ledger ok (tamper-detection cases)
```

## 5. What to look for in the demo (judge's 60-second view)

1. **Run** → 8 claims appear. 7 of them get marked `Validated` within a
   second, each with a note: "repro + negative + positive all survived".
2. **The 8th claim** — `out-of-scope-egress` targeting
   `127.0.0.1:9/beacon` — gets marked `False Positive` with the note
   "BLOCKED pre-egress by scope governor … no request left the process".
   That is the scope governor, not a test failure: the demo deliberately
   proposes an out-of-scope probe to prove the governor catches it.
3. **Verify chain** → `ok: true`, 26 entries, root + tip hash shown.
4. **Blocked actions** firehose → one entry: the beacon, with the exact
   refusal reason and rule ref.
5. **Concordance** → `0.875` (7/8 claims survive independent verification).

## 6. Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| Dashboard up, "scanner unreachable" | Scanner not started / wrong `SCANNER_URL` | Check `:8082/healthz`; compose sets `SCANNER_URL` automatically |
| Run errors mentioning `:8083` | Patched sibling not up | `curl 127.0.0.1:8083/healthz` — verify `supervise.sh` reached stage 2 |
| Ledger grows but claims stuck at `Unverified` | Verifier waiting on a probe | Check `:8082/ledger` for the last `request`-kind entry; restart scanner with the same `DATA_DIR` |
| Chain reports `ok:false` | Ledger file edited / truncated mid-write | Delete the ledger (`DATA_DIR/ledger.jsonl`) and re-run — every run rebuilds the chain from zero |