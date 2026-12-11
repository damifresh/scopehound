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
subscribes to that run's live events over SSE. This is the "let the judge
press the button" path in the walkthrough.

## Budget / scaling

- **Free tier** is enough for the demo: one web service, one CPU, one GB RAM
  sustained. The agent's LLM budget depends on the `LLM_BASE_URL` /
  `LLM_MODEL` you set — if you leave them empty, the demo runs in
  deterministic scripted mode with no LLM spend.
- To scale to production, sharding by asset group is a storage-layer change
  (the evidence ledger is a single ordered log); no rewrite.