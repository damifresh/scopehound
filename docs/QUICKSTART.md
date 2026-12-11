# QUICKSTART

Build and run SCOPEHOUND from scratch. No cloud account required for the
local demo; the Render path is after §3.

## 0. Prerequisites

- Docker + Docker Compose (v2)
- (Optional) Node 20+ — only if you want to run the dashboard sources locally
  instead of using the compiled artifact
- (Optional) A Groq or OpenRouter API key — only to run the *live agent* path
  against cloud LLMs. The **deterministic demo** (repro on the local fixture)
  runs with **no LLM key at all**: agents are driven by a local
  OpenAI-compatible sidecar (Ollama) or by bundled scripted traces.

## 1. Clone

```bash
git clone <your-repo-url> scopehound
cd scopehound
```

## 2. Local demo (Docker)

```bash
docker compose up --build
# dashboard  →  http://127.0.0.1:8080
# fixture     →  http://127.0.0.1:8081   (the intentionally vulnerable app)
# scanner     →  http://127.0.0.1:8082   (agent control plane)
# healthz     →  http://127.0.0.1:8080/healthz
```

On the dashboard:

1. Click **Run SCOPEHOUND**.
2. Watch recon → test → verify → report in real time.
3. Open **Ledger** to see the hash-chained evidence.
4. Open **Verify chain** to re-hash the ledger live.
5. Open **Blocked actions** to see the scope governor at work (it blocks any
   probe outside the manifest).

A full local run completes in under ~3 minutes on a modern laptop and
deterministically re-produces the same validated claims.

## 2b. Run without Docker (optional)

If you do not have Docker, every component in this repo can be run directly:

```bash
cd fixtures && python3 -m http.server 8081            # the vulnerable app
cd scopehound && go run ./cmd/scanner :8082           # control plane
cd scopehound && go run ./cmd/dashboard :8080         # UI
```

The agent's LLM endpoint is configurable; point it at a local Ollama
(`http://127.0.0.1:11434/v1`) to run the *live agent* path fully offline.

## 3. Live deployment (Render)

The `deploy/` directory contains a `render.yaml` (Blueprint) that creates a
single free-tier Web Service running the same Compose file, plus:

- `/healthz` for Render's health probe
- a `RENDER_EXTERNAL_URL` env the dashboard uses to generate shareable links
- a `POST /api/replay` endpoint the demo video hits to trigger a fresh run
  remotely (so a judge can press a button, not just watch a recording)

Deploy (one-time):

```
1. Push to GitHub.
2. Render → New → Blueprint → select the repo.
3. Proceed. One service.
4. Copy the public URL; that's the live demo.
```

That URL is the one you paste in the Devpost submission form.

## 4. Verify the build (for the "Tested" box)

```bash
# Ledger integrity
docker compose exec scanner /app/scanner verify-ledger
# (prints: chain ok, N entries, root hash …, tip hash …)

# Reproduce a specific claim from the ledger
docker compose exec scanner /app/scanner replay <claim-id>
# (exits 0 if the repro survives against a fresh fixture; exits 1 if it
#  was a false positive)
```

## 5. Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| Dashboard 404s on `/` | Service not up yet | `docker compose ps`; `docker compose logs dashboard` |
| "LLM unhealthy" on the scanner | No LLM endpoint / bad key | Set `LLM_BASE_URL` + `LLM_API_KEY` on the scanner, or leave it unset to run in *deterministic scripted* mode |
| No new claims appear | Verifier lane at rate limit | Lower `RPM` or wait; the budget state is on the dashboard |
| `verify-ledger` reports a broken chain | A pre-existing snapshot was tampered | Re-run the demo; the chain is generated fresh each run |