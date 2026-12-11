# Deployment — Render + Docker

Two supported paths. Both produce a **single** live URL.

## 1. One-time: one-click Render (recommended)

1. Push this repo to GitHub.
2. Go to [Render](https://render.com) → **New** → **Blueprint**.
3. Select the repo. Render reads `render.yaml` at the repo root and creates a
   single **free-tier web service** named `scopehound-demo`.
4. Provision. After ~30s the public URL is live.
5. Copy it into the Devpost submission "Live URL" field.

## 2. Ship a custom image

If you want to publish a prebuilt image (or deploy to a non-Render host):

```
docker build -f deploy/Dockerfile.render -t scopehound-demo .
docker run -p 8080:8080 scopehound-demo
# → http://127.0.0.1:8080
```

The same container serves the dashboard at the public port; the scanner and
the intentionally vulnerable fixture are running on localhost inside the
same container.

> **Build-verified.** This image has been built and exercised end-to-end
> locally (colima / Linux-userspace via Docker) — all four processes come up
> healthy and a fresh in-container `POST /api/replay` reproduces the
> deterministic outcome (`7 Validated / 1 False Positive / 1 blocked /
> concordance 0.875 / 26-entry chain re-hash ok`). See `recordings/` for the
> reference-run artifacts.

## Health probes

Render's default health probe hits `/healthz`. The dashboard (port 8080)
serves it. The scanner and the fixture each serve `/healthz` on their own
local ports and are only reachable *internally*.

## Replay the run remotely (for the judge)

The dashboard exposes:

```
POST https://<your-render-host>/api/replay
```

which kicks off a fresh, full, scoped run and returns a run id. The dashboard
polls `/api/status` at ~200 ms and repaints the claim table, the scope card,
and the blocked-event firehose as the run progresses. This is the "let the
judge press the button" path in the walkthrough.

Other proxied endpoints (read-only):

```
GET  https://<your-render-host>/api/status      # run state + snapshot + chain status
GET  https://<your-render-host>/api/verify      # re-hash the entire ledger, live
GET  https://<your-render-host>/api/ledger      # full evidence chain (JSON)
GET  https://<your-render-host>/api/report      # the rendered report
```

## Budget / scaling

- **Free tier** is enough for the demo: one web service, one CPU, 512 MB RAM
  is plenty (Go binaries + two uvicorn workers). No keys, no LLM spend — the
  agents are deterministic by design, which is what makes the reference
  run's `sha256` digests comparable across machines.
- To scale to production, sharding by asset group is a storage-layer change
  (the evidence ledger is a single ordered log); the `DATA_DIR` +
  allow-list policy is the multi-tenant boundary.