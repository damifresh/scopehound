# Walkthrough video script (human-recorded, continuous, no cuts)

**Goal:** a single unedited, ~6-minute continuous screen capture showing an
*end-to-end* run — not a PowerPoint, not a slideshow. A judge should be able
to watch it, follow the dashboard, and end up with the same answer a click on
"Run SCOPEHOUND" produces.

**Duration target:** 5:30 – 6:30. **Recorder:** your machine (screen +
optional system audio if you want to narrate; narration is optional — the
dashboard is self-explanatory, but a 30-second intro helps).

> **Discipline:** one continuous take. If you trip, finish the take, then cut
> out the words. Do not cut out *events.*

---

## Pre-roll (30s, face or voice only)

- "Hi, we're [name]. SCOPEHOUND is a self-verifying multi-agent security
  trust engine. In the next ~5 minutes, without a single narration cut,
  we'll watch it run a scoped security check on a local, intentionally
  vulnerable web app, and watch the system **try to break its own findings.**
  Everything you see live is the report — nothing else."

## Scene 1 — Setup (30s)

- Open a terminal in the repo root.
- `docker compose up --build` (short, shows the build).
- Open the dashboard `http://127.0.0.1:8080`.
- One line: "This is the dashboard. The Run button on the right is going to
  kick off a full orchestration. Let's go."

## Scene 2 — Kick off the run (10s)

- Click **Run SCOPEHOUND.**
- The dashboard switches to a live **run view**: 5 lanes (Recon, Tester,
  Verifier, Reporter, Calibrator) + the ledger + the governance event firehose.

## Scene 3 — Recon maps the scope (40s)

- The Recon lane streams a **scope manifest**: the authorized hosts, paths,
  exclusions.
- Narration: "Recon has just signed the scope manifest. Anything not in this
  manifest cannot be probed. That's the trust root."

## Scene 4 — Tester generates candidate findings (60s)

- The Tester lane starts producing **structured claims**: categories, repro
  steps, expected vs. observed, evidence hashes.
- Narration: "The Tester is running structured probes, not free-form text.
  Each claim has hash-stamped evidence. Watch for the governance event
  firehose on the right — it fires every time the system tries to touch
  something out of scope and *refuses.*"

## Scene 5 — Verifier attacks the claims (90s) — the core

- Each claim "jumps" to Verifier the moment it's ready.
- Narration: "Here's the important part. The Verifier is **not told the
  conclusion.** It re-runs the reproduction independently, and it tries to
  *break* the claim. A claim only becomes Validated if it survives both a
  negative control — a patched target, where the reported behavior should
  *not* happen — and a positive control — a probe that should fail, to prove
  the executor isn't the cause."
- Show: one claim flips from "Under Investigation" → "Validated" as both
  controls pass.
- Show: the Calibrator's tester↔verifier concordance number.

## Scene 6 — Reporter produces the final view (40s)

- The Reporter lane renders the final report with the top finding pinned at
  the top.
- Click into the top finding. The **evidence pane** is visible: request,
  response, hashes, controls, repro steps.
- Narration: "Every finding on this page has a repro, a verify state, and a
  chain of hash-stamped events."

## Scene 7 — Verify the chain yourself (30s)

- Click **"Verify chain."**
- Wait for the "chain ok, N entries, root …, tip …" result.
- Narration: "We re-hashed the entire ledger live. That's the report's
  integrity, in front of you."

## Scene 8 — Prove one finding end-to-end (40s)

- In a new terminal, the dashboard's own API — no special tooling:
  ```bash
  curl -s <live-url>/api/ledger | jq '.entries[] | select(.kind=="blocked")'
  ```
- Narration: "That's the out-of-scope beacon — refused before it left the
  machine, rule reference attached, sitting in the same hash chain as
  everything else."
- Then: `curl -s <live-url>/api/status | jq .snapshot.summary`
- Narration: "Seven validated, one false positive. The judge-facing path:
  hit the API yourself."

## Scene 9 — Hard close (20s)

- Scroll the governance event firehose up.
- "And here are the times the system refused to widen its own scope. We're
  not shipping a prompt wrapper. We're shipping the verification layer,
  because we think that's the product."

---

## Filming notes

- **Resolution 1920×1080, 30fps.** Keep the **governance event firehose
  visible** at all times — that's a differentiator that belongs on screen the
  whole run.
- **Audio:** system audio for the dashboard sounds + a facecam or webcam
  overlay for the intro/close only. No music in the middle.
- **Timing:** if the natural run takes longer than 6:30, it's still good —
  pace is not the requirement. Completeness is.
- **No cuts.** If you misspeak, finish. Cut words only.
- **One re-take max** if the Docker build trips on first boot.
- Final export: MP4, H.264, ≤100MB (Devpost allows large files but smaller is
  kinder to the judges).

## Cast of artifacts (to bundle into Devpost)

- `recordings/walkthrough.mp4` — this video
- `recordings/ledger-trace.jsonl` — the raw evidence chain from a reference
  run (the exact 26 lines; verifiable with any SHA-256 tool)
- `recordings/repro-outputs/<claim-id>.txt` — per-claim evidence files: the
  exact request, the captured response head with the marker in it, the
  negative-control (patched) response where the marker is **absent**, and the
  Verifier's verdict note. A judge can read every claim's proof without
  running anything.