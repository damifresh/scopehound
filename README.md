# SCOPEHOUND

**A self-verifying, multi-agent security trust engine** — entry for the
[ZYRELYX Global AI Hackathon](https://zyrelyx-global-ai-hackathon.devpost.com)
("Architect, deploy, and scale next-generation AI agents and autonomous SaaS").

> ⚠️ **Read first — scope & authorization.** SCOPEHOUND only tests targets that
> an operator explicitly authorizes. Its live demo scans a **local,
> intentionally-constructed vulnerable fixture** that runs in the same
> container as the scanner — so every target address in the claims is
> `127.0.0.1` and nothing the demo probes can ever leave the machine.
> SCOPEHOUND ships a hard scope gate (a four-layer, fail-closed governor on
> the one egress path in the codebase): any target outside the
> operator-authorized allow-list ∩ signed manifest is **refused before a
> single byte leaves the process** and recorded as a governance event in the
> evidence ledger. The demo literally shows this working: one claim targets
> an out-of-scope address, the governor refuses it, the claim comes back
> `False Positive` with the refusal as the verdict, and the ledger holds
> exactly one `blocked` entry for it.

---

## Run it in 4 clicks (deploy to Render)

This repo is a [Render Blueprint](./render.yaml). One free-tier **Web

Service** gives you a public URL that runs the whole demo (dashboard +
scanner + both fixtures in a single container, judge-facing, no setup, no
keys):

1. [render.com](https://render.com) → **New** → **Blueprint**.
2. Select the `damifresh/scopehound` repository. Render reads `render.yaml`
   at the repo root automatically.
3. Confirm: service `scopehound-demo`, **Web Service**, **Free** plan.
4. **Create.** First build ≈ 3–5 min; after that, every push auto-deploys.

The public URL serves:

- `GET  /healthz`       — liveness
- `POST /api/replay`    — kick a fresh full run
- `GET  /api/status`    — run state, claims, scope manifest, chain status
- `GET  /api/verify`    — re-hash the entire evidence ledger, live
- `GET  /api/ledger`    — the full evidence chain (JSON)
- `GET  /api/report`    — the rendered report

> **Why is the demo "127.0.0.1" by design?** The target is a local,
> intentionally-vulnerable fixture that lives in the same container as the
> scanner. Nothing probes can leave the machine — that's the whole point of
> the scope gate. The Render URL exposes only the dashboard; the scanner and
> fixtures are loopback-only *inside* the container.

Full build-from-source instructions (Docker, or bare metal) are in
[deploy/README.md](./deploy/README.md).

---

## What it is

SCOPEHOUND is an autonomous multi-agent system that turns "is this app safe?"
into an **evidenced, adversarially self-verified** answer. It does not emit
opinions — every finding must first **survive refutation**: a dedicated
Verifier agent independently re-runs the reproduction in a fresh executor,
then *attacks* the claim with a **negative control** (the same probe against
a patched copy of the target, where the reported behavior must *not*
reproduce) and a **positive control** (a probe that should be silent). A claim
reaches `Validated` only when all three survive.

This is a **Go core** (stdlib only, zero external dependencies) running:

- a typed **blackboard** (`store`) that is the *only writer* to claim status,
  with an enforced state machine (`AllowedClaimTransitions`),
- an append-only **hash-chained evidence ledger** (`ledger`; JSONL —
  `prev_hash` + per-entry `payload_digest`, `Replay()` re-verifies the whole
  chain in O(N)),
- a four-layer **scope governor** (`governance`) on the one egress choke
  point (`probe`), with refusal events ledgered *by the same function that
  updates the dashboard counter*, so the two agree by construction,
- five **agents** (`recon`, `tester`, `verifier`, `reporter`, `calibrator`)
  wired by a single **orchestrator**,
- a **static dashboard** (`cmd/dashboard`) that proxies the control plane
  (`cmd/scanner`) and shows the run, the scope, the ledger, the blocked-event
  firehose, and a **Verify chain** button that re-hashes the chain live.

## Why it matters (the gap)

Multi-agent systems are everywhere now — CrewAI, AutoGen, LangGraph-based
products all promise autonomous outcomes. But a hard-won lesson from the
field: **autonomous agents are persuasive, not trustworthy.** The more
autonomy you give an agent, the more you need a mechanism that checks its
output. Most agent-security tooling solves "find bugs" (recon + report).
Almost none solve "**verify the agent's own findings are real**" — which is
the actual blocker to trusting autonomous security work. SCOPEHOUND's bet:
**the verification layer is the product**, the scanner is a means to an end.

## The architecture (5 coordinated agents)

```
 operator allow-list ─▶ RECON ─▶ TESTER (claims: shape only, no verdicts)
                                     │
                                     ├──▶ VERIFIER  (adversarial: re-run the
                                     │              repro + negative + positive
                                     │              controls; only path to Validated)
                                     ├──▶ REPORTER  (snapshot; decides nothing)
                                     └──▶ CALIBRATOR (tester↔verifier concordance)

      every outbound byte ─▶ governance.Checker (4 layers, fail-closed)
                                        │  refused  ─▶ ledger: KindBlocked
                                        ▼ allowed  ─▶ probe.Do → http.Client
      every request/response/claim/verdict ─▶ evidence ledger (SHA-256 chain)
```

| Agent | Role | Why it exists |
|-------|------|---------------|
| **Orchestrator** | Wires the agents, publishes the authoritative signed manifest (`allow ∩ {vulnerable fixture, patched sibling}`), sets allow-list & exclusions | The only writer to the governance manifest; scope is *published*, never widened |
| **Recon** | Probes only the allow-listed surface (via the same governed path — even recon is governed); records assets; publishes a signed scope manifest | Separates "what exists" from "what we're allowed to touch" |
| **Tester** | Proposes structured claims: exact repro (method, host:port, path, expected marker), severity, category. **Can only ever emit `Unverified`** — enforced by the store's transition map, not by convention | Produces *proposals with machine-checkable observations*, not prose |
| **Verifier** | Re-runs the repro independently (fresh executor, `stepBase` + fixture base), then probes the *identical path on the patched sibling* (negative control) and a known-silent probe (positive control) | Turns "I think it's vulnerable" into "the marker fired here, didn't fire there, and a control probe stayed silent" |
| **Reporter** | Renders the snapshot (assets, claims, manifest, summary, concordance) — read-only over the store | The judge sees *why* each claim is in its state |
| **Calibrator** | Measures tester↔verifier concordance over terminal claims | A live number for "how well the self-verification held on this run" (demo: 0.875) |

### Verification states (they are never conflated)

`Unverified` · `Under Investigation` · `Validated` · `False Positive` ·
`Requires Manual Review` — and the transition map is enforced in code
(`store.AllowedClaimTransitions`): the Tester *cannot* write `Validated`,
`Validated` is terminal, and a blocked re-run lands in `Requires Manual
Review`, never in `Validated`. "Explaining a vulnerability" and "validating
one" are physically different code paths.

---

## Quick start — self-host (one command, any Docker box you control)

The **zero-token, zero-provider-account** route — ideal for a VPS, a cloud VM,
or a laptop you want to open up. Same image as the live demo:

```bash
git clone https://github.com/damifresh/scopehound.git && cd scopehound
docker compose up --build -d          # builds deploy/Dockerfile.render, then runs
sleep 30                              # build + startup
curl -fsS http://127.0.0.1:8080/healthz          # → {"ok":true,...}
curl -fsS -X POST http://127.0.0.1:8080/api/replay   # start the demo
curl -fsS http://127.0.0.1:8080/api/status          # poll until status is idle
```

Open `http://127.0.0.1:8080` (or `http://<your-server-ip>:8080`) and press
**Run SCOPEHOUND**. The container publishes **port 8080**
(`8080:8080` in `docker-compose.yml`); on a VPS just open 8080 in the host
firewall (and optionally front it with nginx/Caddy). **No provider account,
no API keys, no card.**

Then:

1. **Run SCOPEHOUND** → 8 claims appear. 7 become `Validated` within a
   couple of seconds; 1 (the out-of-scope beacon, `127.0.0.1:9/beacon`)
   becomes `False Positive` — blocked pre-egress by the governor.
2. **Verify chain** → `ok: true`, N entries, root + tip hash (re-hashed live).
3. **Blocked actions** → one entry: the beacon, with the exact rule ref
   (`allow-list(miss)`).

Deterministic outcome on a clean run: **7 Validated / 1 False Positive,
concordance 0.875, 26-entry chain, `blocked: 1`.**

## Live demo

**Self-host (recommended, zero token):** `docker compose up --build` on any box
you control — the server and the git repo are all it needs. The server renders
the same dashboard + `/api/*` you see in the screenshot.

**Optionally on Render ($0/mo, card on file):** the same single container via
[`deploy/Dockerfile.render`](deploy/Dockerfile.render) +
[`render.yaml`](render.yaml) (Blueprint): public port 8080 (dashboard +
`/healthz`), scanner `:8082` and both fixtures `:8081`/`:8083` loopback-only
inside. The dashboard proxies `/api/replay`, `/api/status`, `/api/ledger`,
`/api/verify`, `/api/report` — so a judge can press **Run** on the deployed
instance and watch the same outcome reproduce. See
[`deploy/README.md`](deploy/README.md).

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — design, trust model, scope governor layers, evidence schema, failure behavior
- [`docs/QUICKSTART.md`](docs/QUICKSTART.md) — build & run from scratch, no cloud
- [`docs/PITCH.md`](docs/PITCH.md) — the Devpost submission body
- [`docs/ZYRELYX_ENTRY.md`](docs/ZYRELYX_ENTRY.md) — one-page entry summary
- [`docs/VIDEO_SCRIPT.md`](docs/VIDEO_SCRIPT.md) — end-to-end single-take walkthrough script
- [`docs/SECURITY_POLICY.md`](docs/SECURITY_POLICY.md) — authorization model & guardrails

## Repository layout

```
zyrelyx2026/
├── scopehound/                    # Go module — single module, stdlib only
│   ├── store/                     #   blackboard + claim state machine
│   ├── ledger/                    #   JSONL hash chain (Append/Replay)
│   ├── governance/                #   4-layer scope governor + refusal events
│   ├── probe/                     #   the one egress choke point
│   ├── agents/{recon,tester,verifier,reporter,calibrator}/
│   ├── orchestrator/              #   wiring + authoritative manifest
│   └── cmd/{scanner,dashboard}/   #   :8082 control plane · :8080 UI
├── fixtures/
│   ├── app.py                     #   the intentionally-vulnerable target
│   └── app_patched.py             #   its hardened sibling (negative control)
├── deploy/
│   ├── Dockerfile.render          #   one image: fixtures + scanner + dashboard
│   ├── supervise.sh               #   four-process entry point
│   └── README.md
├── docker-compose.yml             #   same image, local
├── render.yaml                    #   Render Blueprint (free-tier web service)
├── recordings/
│   ├── ledger-trace.jsonl         #   the full 26-entry chain from a reference run
│   └── repro-outputs/<claim>.txt  #   per-claim evidence files
└── docs/
```

## Tests

```bash
cd scopehound
go vet ./...
go test ./...    # governance precedence matrix, ledger tamper-detection
```

---

*Built for the ZYRELYX Global AI Hackathon (deadline 2026-12-31 8:45 PM IST).
Original work — full source in this repo, no proprietary components, no
external Go dependencies.*