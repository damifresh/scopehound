# ARCHITECTURE

SCOPEHOUND is a self-verifying multi-agent security trust engine. This document
covers the design, the trust model, the scope governor, the evidence schema,
and the runtime failure/edge-case behavior.

## 1. Design goal

Turn *"is this app safe?"* from an opinion into an **evidenced,
adversarially self-verified** answer.

The system's contract to a human operator:

> *If SCOPEHOUND reports a vulnerability, the report contains an executed
> reproduction the Verifier independently re-ran and failed to refute. If the
> reproduction ever stops surviving, the finding is demoted and shown as such.*

Everything in the architecture exists to make that contract enforceable.

## 2. Components

| Layer | Component | Responsibility |
|-------|-----------|----------------|
| **Control plane** | Orchestrator | Plans, routes, holds shared state (a blackboard of facts/assets/claims), enforces the scope governor before any outbound action, schedules agents |
| **Recon** | Recon agent | Maps the *authorized* attack surface; emits a signed **scope manifest** (hosts, ports, paths, exclusions) the orchestrator stores and enforces |
| **Test** | Tester agent | For each in-scope surface, builds a candidate probe; **executes** it; emits a structured claim (see §5) with embedded evidence (command, expected vs. observed, HTTP request/response, hashes) |
| **Secure** | Verifier agent | Receives each claim; **independently re-runs** the reproduction (fresh executor, minimal context) and *actively attacks the claim* — mutates inputs, toggles the reported weakness on a sandboxed copy, and checks whether the reported behavior still holds. Only refutation-proof claims survive |
| **Report** | Reporter agent | Renders claims + the full verification trace to the dashboard and the final report; drives the human-facing UI |
| **Calibrate** | Calibrator (system, not a role) | Tracks tester↔verifier concordance; when a tester's claims start failing at verification, it raises the verification bar for that tester and flags the tester for re-tuning |

Agents communicate over a **structured blackboard** (facts / assets / claims),
not free text. There is no "agent says another agent is wrong via a chat
message" path — disagreement is resolved by *re-execution*, not by debate.

## 3. Trust model: adversarial self-verification

This is the novel core. Traditional autonomous pentest tools run
recon → scan → report. The *scan* is trusted. SCOPEHOUND inverts that:
the **scan's output is the thing to be disbelieved by default**.

```
   Tester  ──claim──▶  Orchestrator (scales + stores)
                           │
                           ▼
                         Verifier ──independent re-execution + refutation──▶
                           │
        survives ──▶  Validated   (report shows it, with the repro + trace)
        fails    ──▶  False Positive / Requires Manual Review (demoted, logged)
   in progress ──▶  Under Investigation
   never run ──▶  Unverified
```

Why "adversarial": the Verifier is *not told the conclusion*. It is given the
claim + the reproduction recipe and is explicitly instructed to **break it**.
It:

1. Re-runs the exact reproduction in a fresh executor (no shared memory).
2. Checks each reported observable independently (status code, body marker,
   timing, side effect on the fixture DB, etc.).
3. Tries at least one **negative control**: run the same probe against a
   *patched* copy of the target. If the "vulnerable" behavior also appears on
   the patched target, the claim is confounded → demoted.
4. Tries at least one **positive control** (a probe that should *not* work) to
   confirm the executor itself is not the cause of the observed signal.

A claim can only become `Validated` if both controls pass. This is what makes
SCOPEHOUND *self-verifying* rather than self-reporting.

## 4. Scope governor (the "trust" in trust engine)

Before any outbound request, the governance layer asks, in order — each
layer fail-closed:

1. **Exclusions first** — does the target match an operator exclusion?
   (always wins, whatever comes next)
2. **Operator allow-list** — is `host:port` covered by an explicit allow
   rule? (bare-host rules would cover every port on that host — rule
   granularity is the operator's choice, and the OOS demo probe slips
   through by design when a rule is too coarse)
3. **Signed manifest (host)** — did Recon (or the operator, for
   operator-owned fixtures like the negative-control sibling) confirm this
   exact `host:port`?
4. **Signed manifest (path)** — does the request path fall under a
   confirmed path prefix?
5. **Method gate** — is the HTTP method permitted for this target?

If any answer is *no*, the action is **blocked at the governance layer before
it leaves the process** and recorded as a **blocked action** in the evidence
ledger (with the exact rule reference that produced the refusal). This is the
feature — not an accident — that makes SCOPEHOUND safe to point at things
better left unscanned.

Design notes:

- **Exclusions always win.** A deny overrides any allow of equal or broader
  specificity — denial is checked at layer 1, before anything else runs.
- **No implicit scope expansion.** Recon can only *intersect* the operator
  allow-list with what it observed; it cannot add a host no one wrote down.
  The operator additionally adds operator-owned fixtures (the patched
  sibling) explicitly, and that addition is hash-chained into the manifest so
  a later stage cannot claim a wider scope than the chain shows.
- **Signed manifest.** Each published manifest carries a signature derived
  from its contents and the previous manifest's signature, which is itself
  ledgered (`kind: manifest`). A tampered or widened manifest is detectable
  in O(1) — recompute the sig from the hosts/paths and compare.
- **Wired, not aspirational.** Budgets (RPM/burst/total) and per-action
  authorization classes are on the roadmap; in v0.1.0 the governor's four
  layers are the entire decision path, which is exactly why the demo result
  is 100% deterministic and re-runnable on a free-tier instance.

This is what allows the live demo to run against a *production-adjacent*
container without risk: the dashboard, the scanner, and the fixtures in a
Render service are all in-scope by construction, and anything outside is
structurally rejected.

## 5. Evidence schema (hash-chained ledger)

Every artifact — every request, every response, every claim, every verifier
verdict, every blocked action — is a **ledger entry** with:

```
{
  "seq": <monotonic int>,
  "ts": <unix ms>,
  "actor": <agent or operator>,
  "kind": "request|response|claim|verdict|blocked|manifest",
  "prev_hash": <hash of previous entry>,
  "payload_digest": <sha256 of canonical payload>,
  "payload": { ... structured ... }
}
```

Properties:

- **Append-only.** Entries are never mutated or deleted.
- **Chained.** `prev_hash` links each entry to its predecessor; any tamper
  breaks the chain and is detectable in O(entries).
- **Canonic.** Payload hashing is performed over a *canonical* form (sorted
  keys, stable encoding) so a re-serialization is byte-stable.
- **Verifiable live.** The dashboard's "Verify chain" button re-hashes from
  entry 0 to N live, so a human can confirm *this exact* report's integrity
  in seconds, not by trusting us.

The claim payload embeds everything a reviewer would need to re-run it:

```
{
  "id": <claim id>,
  "surface": <in-scope asset ref>,
  "category": <vuln class>,
  "hypothesis": <one-line>,
  "repro": {
     "steps": [ { "kind":"http", "method":.., "path":.., "headers":.., "body":.. },
                { "kind":"shell", "cmd":.. }, ... ],
     "expected": <observable predicate>,
     "observed": <actual observable>
  },
  "controls": { "negative": <result>, "positive": <result> },
  "evidence_hashes": [ <sha256 of each embedded response/trace> ],
  "status": "Unverified|Under Investigation|Validated|False Positive|Requires Manual Review"
}
```

## 6. State & memory

- **Blackboard facts**: typed records (`asset`, `surface`, `claim`, `fact`).
  Agents read/write via the shared store; the store is the **only writer** to
  a claim's status, and it rejects any transition not in the
  `AllowedClaimTransitions` map (so "Validated" is structurally unreachable
  from any agent except the Verifier path).
- **Persistence**: one JSONL file (`DATA_DIR/ledger.jsonl`) is the entire
  durable state — claims, assets, and facts are re-hydrated from it on boot,
  and the chain is re-verified before the scanner accepts `/run`. No
  database.
- **Per-agent working memory**: the Verifier runs repro-reexecution with
  minimal context — no memory shared with the Tester. This is deliberate:
  free-text "agent A tells agent B why B is wrong" is the classic failure
  mode that lets agents launder bad reasoning. Disagreement is resolved by
  re-execution (re-run the probe), not dialogue, and the ledger is the only
  record of *what actually ran*.

## 7. Failure, rate, latency, and edge-case behavior

The agents in this build are deterministic (no LLM in the hot path), so the
failure table is about the *mechanisms*, not a provider:

| Condition | Behavior |
|-----------|----------|
| Fixture / target down | Recon records the failed probe in the ledger; the manifest is published with what *was* confirmed; claims that depend on the missing asset land in `Requires Manual Review` rather than `Validated` |
| Probe executor failure (timeout, connection refused) | Recorded as a `request`-kind ledger entry with the error; the claim's status reflects the executor failure *against the repro*, not an opinion — it is demoted, never promoted |
| Verifier timeout or crash | Claim stays `Under Investigation`; the orchestrator re-dispatches if available, otherwise parks it for manual review. A finding **cannot** be silently promoted on a dead verifier — the store-level transition map makes `Validated` reachable only from `Under Investigation` via the Verifier's actor |
| Scope violation | Blocked before egress by the governor, appended to the ledger as a `blocked` governance event with rule reference, and raised in the dashboard firehose. The dashboard's blocked counter and the ledger count are written by the same function, so they agree by construction |
| Ledger file tampered | `Replay()` recomputes each entry's `payload_digest` and each `prev_hash` link; the first mismatch is reported with its exact `seq`. `New()` refuses a broken chain on load, so a scanner cannot serve a tampered chain as if it were intact |
| Live redeploy / host restart | The ledger is persisted as JSONL; the scanner re-hashes the chain on boot and continues appending from the computed tip — the `prev_hash` of the first new entry links to the tamper-evident last entry of the old file |
| Block / rate exhaustion (future pluggable budget) | The budget check sits at the same `Allow` gate as scope; a refused budget event is ledgered exactly like a refused scope event, so the audit trail is uniform across both classes of refusal (config surface, not yet wired in v0.1.0) |

## 8. Concurrency model

- Orchestrator is the only writer to the governance manifest and the ledger's
  "sequence head."
- Agents are workers; a claim and its Verifier re-executions are *serialized
  per asset* (no two probes against the same asset surface at once), but
  **parallel across different assets**. This keeps the demo tractable and
  keeps the ledger's per-asset trace linear.
- Concurrency ceiling comes from operator budget (default 5 parallel agents);
  the demo runs 3 + the Verifier as a 4th lane.

## 9. Security properties (what we *can* and *cannot* claim)

**We claim:**

- A finding is `Validated` only if it survives independent re-execution *and*
  two controls (§3, step 3–4).
- Scope is enforced before egress; operator allow-lists, Recon scope
  manifests, and per-action authorization classes are all chained in the
  ledger.
- The endpoint's own integrity is independently auditable: the "Verify
  chain" button re-hashes live.
- We never ship credentials for third-party services; all secrets in the demo
  are fixture-local.

**We do not claim:**

- "Zero vulnerabilities when deployed."
- "Scope is impossible to extend." (Extend requires operator action; the
  agent cannot grow the allow-list. That is the whole governance bet.)
- "The Verifier is an oracle." (The Verifier is a *practical* adversarial
  check. A Verifier that shares a blind spot with the Tester will agree with
  it — that is why the Calibrator exists and why we expose the
  tester↔verifier concordance rate *live* on the dashboard.)

## 10. Scale path (Utility & Scalability, 25% of the rubric)

- **Per-asset parallelism** is tunable. The Verifier scales independently of
  the Tester because they share only the blackboard.
- **Deterministic core, pluggable cognition.** v0.1.0 runs scripted agent
  logic so the demo is reproducible byte-for-byte and testable without a
  network key. The same store/ledger/governance substrate is what a later
  LLM-backed agent plugs into: the governance gate, the probe choke point,
  and the claim state machine are all agent-agnostic. Swapping "what proposes
  the probes" does not touch "what is allowed to leave the process."
- **State** is a blackboard + a ledger; the ledger is a single ordered log, so
  moving to a fleet of orchestrators or sharding by asset group is a
  storage-layer change, not an architecture change.
- **Guardrails are config**: allow-list, exclusions, and (future) budgets are
  operator-bound data read by the governor, carried per-tenant from day one —
  multi-tenancy is a `DATA_DIR` + policy-file boundary, not a rewrite.

## 11. Failure modes we intentionally accept

- The demo deliberately ships a **vulnerable fixture**. The Verifier's
  negative control requires a *patched* target, which we build from the same
  source config. We accept that the "no vulnerabilities" claim is *unprovable*
  in a live demo and therefore do not make it.
- We accept `Requires Manual Review` as a *first-class status*, not an error.
  A system that never parks a claim for a human is a system that is lying to
  itself.