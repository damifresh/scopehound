# SCOPEHOUND

**A self-verifying, multi-agent security trust engine** — entry for the
[ZYRELYX Global AI Hackathon](https://zyrelyx-global-ai-hackathon.devpost.com)
("Architect, deploy, and scale next-generation AI agents and autonomous SaaS").

> ⚠️ **Read first — scope & authorization.** SCOPEHOUND only tests targets that
> an operator explicitly authorizes. Its live demo scans a **local,
> intentionally-constructed vulnerable fixture** inside an isolated
> container. SCOPEHOUND ships a hard scope gate: any target outside the
> operator-authorized allow-list is rejected before a single probe leaves the
> machine. Scope creep, wildcard expansion, and excluded-asset filtering are
> first-class features, not afterthoughts.

---

## What it is

SCOPEHOUND is an autonomous multi-agent system that turns "is this app safe?"
into an **evidenced, adversarially self-verified** answer. It does not emit
opinions — every finding the system reports must first **survive refutation**:
a dedicated verifier agent independently re-runs the reproduction and tries to
disprove the claim. If the reproduction does not survive, the finding is
demoted to *Unverified* and is never surfaced as a vulnerability.

This makes SCOPEHOUND fundamentally different from a prompt wrapper or a
"vulnerability chatbot": it is a **trust engine for agent-produced security
claims**, with a hash-chained evidence ledger, a scope governor, and a live
web dashboard showing the full agent hand-off and verification trail.

## Why it matters (the gap)

Multi-agent systems are everywhere now — CrewAI, AutoGen, LangGraph-based
products all promise autonomous outcomes. But a hard-won lesson from the
field: **autonomous agents are persuasive, not trustworthy.** The more
autonomy you give an agent, the more you need a mechanism to check its output.

Most agent security tooling solves "find bugs" (recon + report). Almost none
solve "verify the agent's own findings are real," which is the actual blocker
to trusting autonomous security workloads. SCOPEHOUND's core bet is that the
**verification layer is the product** — the test layer is a means to an end.

## The architecture (5 coordinated agents)

```
                ┌─────────────────────────────────────────────┐
                │                  ORCHESTRATOR                │
                │   routes work, enforces scope, holds state   │
                └───────┬─────────────┬─────────────┬─────────┘
                         │             │             │
            ┌────────────▼───┐  ┌──────▼─────┐  ┌───▼──────────┐
            │   RECON        │  │  TESTER    │  │  REPORTER    │
            │ map attack     │  │ build &    │  │ render the   │
            │ surface, scope │  │ attempt    │  │ + trace view │
            └────────────┬───┘  │ findings   │  └──────────────┘
                         │      └──────┬─────┘
                         ▼             ▼ each candidate
                   ┌─────────────────────────────────────────┐
                   │              VERIFIER                    │
                   │ independently re-runs the reproduction,  │
                   │ actively tries to REFUTE it; only        │
                   │ refutation-proof claims survive          │
                   └───────────────────┬─────────────────────┘
                                       ▼
            ┌────────────────────────────────────────────────────┐
            │           EVIDENCE LEDGER (hash-chained)            │
            │   +  CALIBRATOR: tracks verifier vs. tester concord │
            └────────────────────────────────────────────────────┘
```

| Agent | Role | Why it exists |
|-------|------|---------------|
| **Orchestrator** | Plans, routes, holds shared state, enforces the scope governor before any outbound action | Single source of truth for scope + concurrency |
| **Recon** | Maps the authorized attack surface; emits a *scope manifest* the orchestrator signs | Separates "what exists" from "what we're allowed to touch" |
| **Tester** | Builds and **executes** candidate probes; produces a structured repro (command, expected, observed, HTTP/traffic evidence) | Produces *evidence*, not prose |
| **Verifier** | Re-runs the repro **independently** and attacks it (mutates inputs, disables the reported weakness in a sandboxed copy, checks whether the claim still holds) | Turns "I think it's vulnerable" into "the repro survived 3 independent refutations" |
| **Reporter** | Renders findings + the full verification trace to the dashboard and the final report | The human sees *why* they can trust it |
| **Calibrator** (system) | Tracks tester–verifier concordance over time; auto-escalates when a tester's claims start failing verification | A feedback layer that makes the system *calibrate*, not just repeat |

### Verification states (we never conflate them)

Every claim carries exactly one of: `Unverified` · `Under Investigation` ·
`Validated` · `False Positive` · `Requires Manual Review`. "Explaining a
vulnerability" and "validating one" are different rows in the ledger — that
distinction is the whole point.

---

## Quick start (local, no cloud required)

```bash
# 1. Clone
git clone <repo-url> scopehound && cd scopehound

# 2. Build & launch the fixture + scanner (isolated Docker)
docker compose up --build

# 3. Open the dashboard
open http://127.0.0.1:8080
# Click "Run SCOPEHOUND" → watch recon → test → verify → report in real time
```

That's the whole loop. The demo runs a scoped sweep against the local
vulnerable fixture and produces a live trace + final report.

## Live demo (Render)

A free Render instance runs the same compose file and serves the dashboard
with a `/healthz` probe and a "re-run now" button, so a judge can trigger a
full scoped run live. See [`deploy/README.md`](deploy/README.md).

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — design, trust model, scope governor, evidence schema
- [`docs/QUICKSTART.md`](docs/QUICKSTART.md) — build & run from scratch
- [`docs/ZYRELYX_ENTRY.md`](docs/ZYRELYX_ENTRY.md) — the 1-page hackathon entry text
- [`docs/VIDEO_SCRIPT.md`](docs/VIDEO_SCRIPT.md) — end-to-end walkthrough script (human-recorded)
- [`docs/SECURITY_POLICY.md`](docs/SECURITY_POLICY.md) — authorization model, guardrails, limits

## Repository layout

```
scopehound/     # core Go module: orchestrator + the 5 agents + evidence ledger
fixtures/       # the intentional vulnerable web app (Dockerfile + attack fixtures)
docs/           # architecture, quickstart, entry, video script, policy
deploy/         # Render + docker-compose deployment
scripts/        # dev + repro helpers
recordings/     # final walkthrough video + raw traces (added at recording time)
```

---

*Built for the ZYRELYX Global AI Hackathon (deadline 2026-12-31). Original
work — full source in this repo, no proprietary components.*