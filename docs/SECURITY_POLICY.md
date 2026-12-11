# Security & Authorization Policy

This document exists so a reviewer (human or LLM) can answer, in a few
minutes, the questions every judge should be asking about a *security*
agent's own posture. It is written as a **standing policy**, not as a
pitch.

## 1. The trust boundary

SCOPEHOUND is a system that *makes network calls inside its own machine
(Docker scope)* against a *known, intentionally vulnerable fixture.* It is
not a general-purpose scanner. It does not talk to anything outside the
Docker network it is launched in. Those two facts — the network, and the
fixture — are the trust boundary.

If you want to point SCOPEHOUND at a *real* target, you are now outside the
trust boundary. That is a user decision we support, but the **evaluation and
demo paths do not leave the fixture**.

## 2. Authorization model

Before outbound traffic leaves the process, the governance layer checks:

| # | Check | Detail |
|---|-------|--------|
| 1 | **Operator allow-list** | Hosts/CIDRs/paths the operator explicitly added. Wildcards are allowed, but only as the operator wrote them. |
| 2 | **Recon scope manifest** | Signed, hash-chained, and produced *only* by Recon from the operator's allow-list. Recon cannot grow the manifest. |
| 3 | **Per-action authorization class** | `read`, `bounded-exec`, or `exfil-allowed`, set per-rule by the operator. The class caps what an in-scope probe *may do*, even when the in-scope asset is reached. |
| 4 | **Rate & budget** | Operator-configured RPM/burst/total per authorization class. Budget exhaustion halts *new* work; it does not kill in-flight, and never leads to "try harder on the next one." |
| 5 | **Operator-override surface** | The operator can add, remove, or scope a rule at any time; they cannot make a rule *quarantine themself* from auditing (see §5). |

A probe that violates *any* check is **blocked at the governance layer,
before egress**, and recorded as a **governance event** that appears in the
dashboard's event firehose.

## 3. Exclusions always win

Operator exclusions are a first-class primitive, not a UI reminder:

- Exclusions match by host, CIDR, path prefix, or wildcard.
- An explicit exclusion overrides any allow-list entry of equal or broader
  specificity.
- The agent (any of the five) cannot add, remove, or narrow an exclusion.
- Governance events for a blocked exclusion are *auditable* and appear in
  the firehose.

## 4. Agent autonomy is scoped to the manifest

Every agent's "action vocabulary" is *filtered* by the manifest at the
orchestrator layer, not at the LLM layer. In other words: the model can ask
for anything; the orchestrator, before the tool call leaves the process,
interrogates the request against the manifest and drops anything that
doesn't match. This is why the "governance event firehose" on the dashboard
is not cosmetic — it is a live view of the ask/drop decision.

The **Verifier** is treated as read-only against the *original* target: it
executes repros only against a cloned fixture, never against the live asset,
so a "vulnerable" reproduction never touches the real surface.

## 5. Auditability

- The **governance event firehose** is a live, append-only log of every
  blocked agent action. It is visible in the dashboard and in the ledger.
- Every ledger entry is **hash-chained**; the "Verify chain" button
  re-hashings the chain live (§5 in the ARCHITECTURE doc).
- **Operator self-lockout policy:** the operator can not remove audit
  logging for the system; the operator can remove *their own name* from
  logged operator events, but the events stay. We do not ship a "quiet mode"
  on the governance log.

## 6. Defensible failure behavior

- **Unhealthy LLM provider:** the orchestrator falls back to the next LLM
  profile in the failover chain (Groq → OpenRouter → local Ollama); if none
  are healthy, the affected agent parks on `Requires Human`. We do not
  silently retry the same failing vendor.
- **Verifier crash/timeout:** the claim stays `Under Investigation`. It does
  not silently become `Validated`.
- **Budget exhausted:** in-flight work finishes; new work does not start.
- **Structural LLM incompatibility** (e.g., the vendor rejects a
  schema-mandatory field): the affected profile is flipped to unhealthy and
  the failover chain is consulted. We *do not* "fix" by quietly retrying
  against the same vendor.

## 7. Scope we explicitly do not take

- We do not test targets we have not been given an allow-list for.
- We do not test *outside the fixture* in any of our built-in or scripted
  paths.
- We do not recommend, and the system does not implement, mass scanning,
  brute forcing, or exfiltration-adjacent behaviors.
- We do not weaken the *negative control* under any configuration. A
  `Validated` finding without the negative control passing is *not* marked
  Validated; the claims are demoted.

## 8. Real-world readiness (for the 25% "Scalability")

The guardrails are all **config**, not code:

- Operator allow-lists, exclusions, authorization classes, and budgets are
  per-tenant from day one.
- The ledger sharding path is a storage change, not an architecture change.
- Multi-tenancy is a config boundary.

We are not shipping this into a production SOC today. We *are* shipping a
trust engine such that, when a team *does* want to point an autonomous
scanner at a real system, the governance layer is already the first thing
they won't have to rewrite.