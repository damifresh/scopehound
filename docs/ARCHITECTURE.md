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

Before any outbound request, the governance layer asks:

1. Is the target (host:port, path, method, param) inside the **signed scope
   manifest** produced by Recon?
2. Is it inside the **operator's allow-list** (added explicitly, with optional
   wildcard + explicit exclusions)?
3. Does the action fall inside the **authorization class** the operator
   granted (read / bounded-exec / exfiltration-allowed, etc.)?
4. Is the action rate within the operator's budget (RPM, burst, total)?

If any answer is *no*, the action is **blocked at the governance layer before
it leaves the process** and recorded as a **blocked action** in the audit
log. This is the feature — not an accident — that makes SCOPEHOUND safe to
point at things better left unscanned.

Governance also:

- **Exclusions always win.** An explicit exclusion (host, CIDR, path prefix,
  path wildcards like `/*`, or a full deny) overrides any allow-list entry of
  equal or broader specificity.
- **No implicit scope expansion.** A wildcard in the operator allow-list
  expands *within* what the operator wrote; the Recon agent cannot grow the
  allow-list unilaterally. SCOPEHOUND cannot raise its own scope.
- **Signed manifest.** The Recon scope manifest is hash-chained (see §5) so a
  later stage cannot claim an element was in scope when it was not.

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
  "payload_hash": <hash of this entry's payload>,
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
  Agents read/write via the orchestrator's shared store (PG for the demo; an
  in-memory + JSONL snapshot for the local demo).
- **Per-agent working memory**: compact context kept in the agent's own
  session (bounded by a soft cap; overflow is triggered to the Compactor, not
  a hard window). Facts the agent no longer holds locally are still *queryable*
  — memory is *shared but not co-located*.
- **No cross-agent free text.** Disagreement is resolved by re-execution, not
  dialogue (see §3). This is deliberate: free-text "agent A tells agent B why
  B is wrong" is the classic failure mode that lets agents launder bad
  reasoning. The ledger is the only record of *what actually ran*.

## 7. Failure, rate, latency, and edge-case behavior

| Condition | Behavior |
|-----------|----------|
| LLM provider 400 / 429 | Retried with exponential backoff, with a per-tool-call ceiling; if the provider is *structurally* incompatible (e.g., it rejects a required field), the loop is **not** retried — it flips the affected profile to "unhealthy" and falls over to the next profile in the failover chain; if none remain, the agent parks on `Requires Human` rather than silently degrading |
| LLM structured output malformed | Validated against the claim schema; on failure, the call is replayed *once* with a stricter prompt, then demoted to `Unverified`; we never silently "fix" a bad claim |
| Tool / executor failure | Recorded in the ledger; the claim's status reflects the executor failure *against the repro*, not against the system's opinion |
| Verifier timeout or crash | Claim stays `Under Investigation`; the orchestrator re-dispatches to another Verifier if available, otherwise parks it for manual review. A finding *cannot* be silently promoted on a dead verifier |
| Rate limit / budget exhausted | Orchestrator stops dispatching *new* work; in-flight work finishes and is written to the ledger; the dashboard shows the budget state live |
| Scope violation (operator or recon) | Blocked before egress, logged, raised as a **governance event** visible in the dashboard; this is one of the loudest signals in the demo |
| Live redeploy / host restart | Ledger is persisted to disk; on boot the orchestrator *re-hashes the chain* and re-binds in-flight agent sessions to the persisted blackboard — no state is lost across a restart |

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

- **Per-asset parallelism** is tunable (2→N). The Verifier lane scales
  independently.
- **Provider failover chain** (§7) lets the same demo run against Groq /
  OpenRouter / local Ollama without a code change; in production this is the
  standard path to a self-hosted inference budget.
- **State** is a blackboard + a ledger; the ledger is a single ordered log, so
  moving to a fleet of orchestrators or sharding by asset group is a
  storage-layer change, not an architecture change.
- **Guardrails are config** (RPM, burst, total, authorization class) and are
  carried per-tenant from day one — multi-tenancy is a config boundary, not a
  rewrite.

## 11. Failure modes we intentionally accept

- The demo deliberately ships a **vulnerable fixture**. The Verifier's
  negative control requires a *patched* target, which we build from the same
  source config. We accept that the "no vulnerabilities" claim is *unprovable*
  in a live demo and therefore do not make it.
- We accept `Requires Manual Review` as a *first-class status*, not an error.
  A system that never parks a claim for a human is a system that is lying to
  itself.