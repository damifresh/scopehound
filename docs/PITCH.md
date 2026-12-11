# PITCH — Devpost submission body

> Paste into the Devpost "About this project" field (or attach as-is).
> Title field: **SCOPEHOUND — a self-verifying multi-agent security trust engine**
> Tags: security, agents, devtools, python, go
> Attachments: GitHub repo, live Render URL, walkthrough video, `recordings/ledger-trace.jsonl`

---

## One-liner

An autonomous agent that *finds* security issues is a commodity. An autonomous
agent that **proves its findings are real** — with executed, re-runnable,
hash-chained evidence that any judge can re-verify in seconds — is the product.

## The problem

Multi-agent security scanners are everywhere, and they are persuasive. A
hard-learned lesson from the autonomous-workload era is that **agents are not
trustworthy by default**: the more autonomy an agent gets, the more you need a
mechanism that independently checks what it claims to have done.

Every framework we surveyed (CrewAI, AutoGen, LangGraph and their community
"scanner" templates) has the same shape — an agent *produces* a finding, and a
human *trusts* the prose. Concretely, three problems follow:

1. **False positives are indistinguishable from true positives on the report.**
   The scanner says "XSS found"; there is no artifact that says *the script tag
   actually landed in the response with our marker, verbatim, at time T, and it
   does NOT land when we hit the patched build of the same target.*
2. **The audit trail is not tamper-evident.** A log file you can edit is not
   evidence.
3. **Scope discipline is a prompt, not a mechanism.** "Stay in scope" is in the
   system prompt; it is not enforced in the network path. The agent can drift
   (intentionally or not) and nothing stops the request.

SCOPEHOUND's thesis: **the verification layer is the actual product.** The
scanner is a means to an end.

## What we built

SCOPEHOUND is a Go core (zero external dependencies — stdlib only) running a
five-agent pipeline over a shared blackboard, with an adversarial verifier, a
hard scope governor in the egress path, and an append-only hash-chained
evidence ledger.

```
operator allow-list ─▶ Recon ─▶ Tester (claims, no execution of verdicts)
                              └▶ Verifier (adversarial: re-run + 2 controls)
                              └▶ Reporter (snapshot only — decides nothing)
                              └▶ Calibrator (tester↔verifier concordance)
        every outbound byte ─▶ scope governor ─▶ evidence ledger (SHA-256 chain)
```

- **Recon** maps only the operator's allowed surface and publishes a
  *signed scope manifest* = allow-list ∩ confirmed. This is the trust root.
- **Tester** builds candidate probes and emits **structured claims** (surface,
  category, severity, exact reproduction steps with expected marker). The
  Tester can *only ever* put a claim in `Unverified` — a store-level state
  machine rejects any other transition from the Tester (enforced in code,
  not prompt).
- **Verifier** (the novel core) receives each claim with a single instruction:
  *reproduce it and try to disprove it.* For every claim it:
  1. **re-runs the reproduction** in a fresh executor with minimal context;
  2. runs a **negative control** — the same probe path against a *patched
     sibling* of the target, a trivially-hardened copy where the reported
     behavior must NOT reproduce. If the marker fires there, the claim is
     confounded (the signal isn't specific to the reported weakness) and is
     demoted;
  3. runs a **positive control** — a probe that should *not* fire. If it does,
     the executor itself is the artifact and the claim is demoted.

  A claim transitions to `Validated` only when the independent re-run shows
  the marker **and** the negative control is clean **and** the positive control
  is silent. Every other path lands in `False Positive` or
  `Requires Manual Review` — never `Validated`.
- **Reporter** renders the snapshot. It is deliberately dumb: it reads, it
  does not decide.
- **Calibrator** tracks tester↔verifier concordance live. A Tester whose
  claims keep failing verification raises its own verification bar.

Two mechanisms do the heavy lifting:

1. **The scope governor** sits in the *only* egress path in the codebase (one
   function; enforced by code review and by the fact that the network stack
   is `probe.Do` → `gov.Allow` → `http.Client`). Policy is four layers, each
   fail-closed: operator exclusions → operator allow-list (host:port rules) →
   signed manifest hosts → signed manifest paths, then a method gate. Anything
   not explicitly allowed is **refused before a byte leaves the process** and
   appended to the ledger as a `blocked` governance event with its exact rule
   reference. The demo proves it live: the pipeline deliberately proposes an
   out-of-scope probe to `127.0.0.1:9/beacon`, the governor refuses it, the
   claim comes back `False Positive` with the refusal as the verdict — and the
   ledger shows exactly one `blocked` entry, which matches the dashboard
   counter by construction (both are written by the same function at the same
   moment).
2. **The evidence ledger** is a JSONL append-only chain. Each entry carries
   `prev_hash` (the SHA-256 of the canonical serialization of its predecessor)
   and a `payload_digest` of its own payload. `Replay()` re-reads the file,
   re-computes every digest and every link, and reports `ok:false` at the
   *exact seq* of the first tampered entry. Flipping any single byte of the
   file breaks the chain — which is what the dashboard's **Verify chain**
   button demonstrates, live, in front of the judge.

## Why this wins on the rubric

| Rubric (wts) | Our move |
|---|---|
| **Technical architecture (35%)** | Zero-dependency Go core: typed blackboard with an *enforced* claim state machine, hash-chained ledger with per-entry digest verification, a four-layer fail-closed governor as the sole egress choke point, multi-agent pipeline with clean role separation (store is the only claim writer; only the Verifier can validate). Unit tests cover the governance precedence matrix and ledger tamper-detection. Not a demo script — a deployable service. |
| **Innovation (25%)** | The verification layer IS the product. No framework we found ships a Tester/Verifier separation where the Verifier is *structurally* incapable of validating: state-machine enforcement on the store, negative control against a patched sibling, positive control of the executor, and a scope governor that makes scope a *mechanism* rather than a prompt. |
| **Utility / Scalability (25%)** | The ledger is one ordered log → sharding per asset is a storage decision, not an architecture change. Guardrails are config. The same code that runs one fixture on a free Render instance runs N orchestrators against N assets by changing env vars, not code path. Multi-tenancy is a `DATA_DIR` + allow-list boundary. |
| **Execution / Demo (15%)** | Live URL (Render free tier). One continuous unedited walkthrough; the judge can hit **Run** on the deployed instance and watch the same 7-Validated / 1-blocked outcome reproduce. `recordings/ledger-trace.jsonl` in the repo is the full 26-entry chain from a reference run, plus per-claim evidence files. |

## What you'll see in the demo (and why it's real)

Against a **local, intentionally vulnerable fixture** (running in the same
container as the scanner — so every target address is `127.0.0.1` and
nothing the demo does can leave the box):

- **8 claims** proposed: reflected XSS ×2, path traversal, broken access
  control, IDOR, sensitive-data exposure, SQLi (tautology), and one
  *out-of-scope* probe (`127.0.0.1:9/beacon`) planted to trip the governor.
- **7 become `Validated`** — each one after an independent re-run found the
  marker verbatim in the response (e.g. `TOPSECRET-CANARY-LEAKED-DO-NOT-LOG`
  from the `/files/..%2fsecret_canary.txt` path traversal) **and** the same
  path on the patched sibling returned it *without* the marker.
- **1 becomes `False Positive`**: the OOS beacon, blocked pre-egress. The
  dashboard's **Blocked actions** firehose shows the refusal in real time
  with the rule ref; the ledger holds exactly one `blocked` entry for it.
- **Verify chain** → `ok: true`, 26 entries, root hash + tip hash, in <100 ms.
- **Concordance** → 0.875 (7/8) — the live tester↔verifier agreement metric.
- The whole thing is deterministic: re-run it at deploy time, same result,
  fresh chain, same sha-256-shaped digests per entry.

## The honest limits

- We do not claim "zero vulnerabilities" — we claim **verified findings vs.
  unverified claims**, and we expose the concordance number live so the gap
  is visible, not hidden.
- The Verifier is not an oracle. It is a practical adversarial check: an
  independent repro plus two controls. A claim that defeats all three is
  `Validated` with high confidence, not with certainty.
- The fixture is deliberately vulnerable. This demonstrates the *system*,
  not any real-world target, and the scope governor is the reason no real
  target could ever be touched by mistake: scope is enforced in the egress
  path, not in an LLM's intentions.
- Deployment is a single Render web service; the scanner and both fixtures
  are loopback-only inside the container. That is a feature — the reviewer's
  only external surface is the dashboard and its read-only API proxies.

## Repository layout

```
zyrelyx2026/
├── scopehound/               # Go module (stdlib only)
│   ├── store/                #   blackboard + claim state machine
│   ├── ledger/               #   JSONL hash chain (Append/Replay/verify)
│   ├── governance/           #   4-layer scope governor + ProbeEvent
│   ├── probe/                #   the ONE egress choke point
│   ├── agents/               #   recon, tester, verifier, reporter, calibrator
│   ├── orchestrator/         #   wiring + authoritative manifest
│   └── cmd/{scanner,dashboard}/
├── fixtures/
│   ├── app.py                #   intentionally vulnerable FastAPI target
│   └── app_patched.py        #   hardened sibling (negative-control target)
├── deploy/Dockerfile.render  #   single image: fixture+patched+scanner+dashboard
├── docker-compose.yml        #   identical image, local
├── render.yaml               #   Render Blueprint (free-tier web service)
├── recordings/               #   reference run: full 26-entry chain + 8 evidence files
└── docs/                     #   QUICKSTART, ARCHITECTURE, THIS PITCH
```

## 60-second walk-through script (for the video)

1. Open the live URL → **Run SCOPEHOUND** (one click).
2. ~10 s. Claim table fills: 8 rows, statuses flip live
   (`Unverified → Validated` ×7, `→ False Positive` ×1).
3. Click the blocked row → its verdict shows the exact governor refusal
   (`no allow-list rule covers 127.0.0.1:9/beacon; rule: allow-list(miss)`).
4. **Blocked actions** card: one entry, same URL, matching rule ref.
5. Hit **Verify chain** → green `ok:true`, 26 entries, root + tip hash.
6. Point at **concordance 87.5%** — "this is what the self-verification
   actually did on this run, not what the report claims."
7. Paste the ledger into the terminal, `wc -l` → 26 lines; edit one byte in a
   copy, re-run verify → `ok:false` at seq N. (Tamper-demonstration, 10 s.)
```
```