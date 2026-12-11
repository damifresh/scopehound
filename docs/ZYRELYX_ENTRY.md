# ZYRELYX ENTRY — one-page summary

> Paste this (or adapt it) into the Devpost submission "Description" field,
> attach the repo, the live URL, and the walkthrough video.

## Title

**ScopeHound — a self-verifying multi-agent security trust engine**

## One-liner

An autonomous agent that finds security issues is a commodity. An autonomous
agent that **proves its findings are real** — in front of you, with executed,
re-runnable, hash-chained evidence — is the product.

## The problem

Multi-agent systems are everywhere, and they are persuasive. But a hard-learned
lesson in autonomous workloads is that **agents are not trustworthy by
default**: the more autonomy you give one, the more you need a mechanism that
checks what it claims to have done. Existing "agent security" tools
(AutoGen-, CrewAI-, LangGraph-based) all have the same shape — an agent
*produces* findings and a human *trusts* them. The verification layer is
missing, because with a human in the loop it wasn't needed. It becomes the
bottleneck the moment you leave the human in the loop.

SCOPEHOUND exists because we think the **verification layer is the actual
product.** The scanner is a means to an end.

## What we built

A 5-agent pipeline + a calibrator and a signed, hash-chained evidence ledger:

1. **Recon** — maps the *authorized* attack surface and emits a signed **scope
   manifest** (this is the trust root for everything that follows).
2. **Tester** — builds candidate probes and **executes** them, producing
   structured claims with embedded evidence, not prose.
3. **Verifier** — the novel core. It receives each claim and is *explicitly
   instructed to disprove it.* It re-runs the reproduction in a fresh executor,
   and attacks the claim with a **negative control** (a patched target, where
   the reported behavior should *not* occur) and a **positive control** (a
   probe that should fail, to prove the signal isn't the executor). A claim can
   only become `Validated` if both controls pass.
4. **Reporter** — renders the finding + the full verification trail.
5. **Calibrator** (system) — tracks tester↔verifier concordance over time;
   when a Tester's claims start failing at verification, it raises the bar for
   that Tester.

A hard **scope governor** sits in front of every outbound call: any target
outside the operator-signed manifest is **blocked before it leaves the
machine** and logged as a *governance event*. Exclusions always win; the agent
cannot widen its own scope.

## Why this wins on the rubric

| Rubric | Our move |
|--------|----------|
| **Technical (35%)** | Zero-dependency Go core (stdlib only): a typed blackboard with an *enforced* claim state machine, a hash-chained evidence ledger with per-entry digest verification, a four-layer fail-closed scope governor on the single egress path, and a five-agent pipeline where the Reporter decides nothing and the Verifier is the only route to `Validated`. Unit tests cover the governance precedence matrix and ledger tamper-detection. Not a toy, not a monolith, not "it works when I run it" — it runs on a free Render instance with a one-line Blueprint. |
| **Innovation (25%)** | The verification layer is the product, not an afterthought. No one we surveyed (CrewAI, AutoGen, LangGraph offerings) ships a Tester + adversarial-Verifier separation with executed negative/positive controls on every claim. We do. |
| **Utility / Scalability (25%)** | Guardrails are config (RPM, burst, total, authorization class), not code; multi-tenancy is a config boundary. The ledger is a single ordered log, so sharding per asset is a storage change, not an architecture change. The demo runs on a free Render instance and the same compose file scales to N orchestrators. |
| **Execution / Demo (15%)** | Live URL on Render. The video is a single continuous, unedited run: recon → test → verify → report, with the ledger and the "Verify chain" button in frame. A judge can replay the run live on the deployed instance at any time after. |

## What you'll see in the demo (and why it's real)

- A full scoped run against a **local, intentionally vulnerable fixture**
  (the demo container, by construction).
- A live **reconciliation view** on the dashboard: each claim, its evidence
  hashes, its verification controls, its status, and the *delta* between the
  Tester's initial read and the Verifier's verdict — the exact moment a
  claim flips, in real time.
- A **governance event** firehose: live list of the block-and-log calls the
  scope governor made. We show you the system *refusing to do the thing you
  wouldn't want it to do.*
- A **"Verify chain"** button that re-hashes the ledger from entry 0 to N
  *in front of you,* so the integrity of the report you're looking at is
  auditable in seconds — not on faith.
- A **repro** of the top finding, one command:
  `scanner replay <claim-id>` — exits 0 if the recorded behavior is
  reproducing today, 1 if the claim no longer holds. Replay is the
  judge-facing "run the test yourself" path.

## The honest limits (we'd rather the rubric reward honesty)

- We do not claim "zero vulnerabilities."
- We do not claim the Verifier is an oracle — it is a practical adversarial
  check, and we expose the tester↔verifier concordance rate *live*, so a
  judge can see exactly how well the self-verification held on this run.
- We ship a deliberately vulnerable fixture for the demo. This is a test of
  the *system*, not of any real target.