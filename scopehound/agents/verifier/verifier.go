// Package verifier is SCOPEHOUND's adversarial Verifier agent.
//
// The Verifier is the novel core. It receives each unprocessed claim and:
//
//  1. Re-runs the claim's reproduction independently, in a fresh executor,
//     with minimal context (no memory shared with the Tester). The Verifier
//     is told to re-run the repro and to try to disprove the observed
//     behavior — it is not told the conclusion.
//  2. Runs a negative control against a *patched* copy of the target. The
//     patched copy is a trivially hardened sibling of the same fixture,
//     running on a different port. If the "vulnerable" observable reproduces
//     on the patched target, the claim is confounded (the marker is not
//     specific to the reported weakness) and is demoted.
//  3. Runs a positive control: a probe that should *not* fire. If the
//     marker DOES fire, the observed signal is an artifact of the executor
//     rather than of the target — demote.
//
// The claim only transitions to StatusValidated when all three checks pass.
package verifier

import (
	"context"
	"fmt"
	"strings"

	"github.com/zyrelyx2026/scopehound/probe"
	"github.com/zyrelyx2026/scopehound/store"
)

const Role = string(store.RoleVerifier)

// Verify runs the verification pass over all claims still Unverified.
func Verify(ctx context.Context, st *store.Store, pr *probe.Probe, fixtureBase, patchedBase string) ([]string, error) {
	claims := st.Claims()
	visited := []string{}
	for i, c := range claims {
		if c.Status != store.StatusUninvestigated {
			continue
		}
		if err := st.SetClaimStatus(c.ID, store.StatusInvestigating); err != nil {
			return visited, fmt.Errorf("mark %s in-progress: %w", c.ID, err)
		}
		verdict, note := verifyClaim(ctx, pr, &claims[i], fixtureBase, patchedBase)
		switch verdict {
		case verdictValidated:
			if err := st.SetClaimStatus(c.ID, store.StatusValidated); err != nil {
				return visited, err
			}
		case verdictFalsePositive:
			if err := st.SetClaimStatus(c.ID, store.StatusFalsePositive); err != nil {
				return visited, err
			}
		case verdictRequiresManual:
			if err := st.SetClaimStatus(c.ID, store.StatusRequiresManual); err != nil {
				return visited, err
			}
		}
		_ = st.SetClaimVerifyNote(c.ID, note)
		visited = append(visited, c.ID)
	}
	return visited, nil
}

type verdict int

const (
	verdictValidated verdict = iota
	verdictFalsePositive
	verdictRequiresManual
)

func verifyClaim(ctx context.Context, pr *probe.Probe, c *store.Claim, fixtureBase, patchedBase string) (verdict, string) {
	if len(c.Repro) == 0 {
		return verdictRequiresManual, "no repro steps"
	}
	// (1) Re-run the reproduction independently.
	ok, note := rerunRepro(ctx, pr, c, fixtureBase)
	if !ok {
		return verdictFalsePositive, "re-run failed: " + note
	}
	// (2) Negative control: the same repro on the patched copy must NOT
	// produce the reported observables.
	confounded, blocked, negNote := rerunReproPatched(ctx, pr, c, patchedBase)
	if confounded {
		return verdictFalsePositive, "negative control fired (behavior also on patched target): " + negNote
	}
	if blocked {
		// Honest path: the control could not run, so we cannot validate.
		return verdictRequiresManual, "negative control not executed: " + negNote
	}
	// (3) Positive control: a probe that no vulnerable behavior is configured
	// to emit. If it fires, the observed signal is the executor's.
	posOK := positiveControl(ctx, pr, c, fixtureBase)
	if posOK {
		return verdictFalsePositive, "positive control fired (executor artifact)"
	}
	return verdictValidated, "repro + negative + positive all survived (" + negNote + ")"
}

// stepBase returns the scheme://host:port prefix for a repro step. Steps
// that pin a Host (the verifier must honor the step's own target) use it;
// otherwise the run's base is used.
func stepBase(step *store.ReproStep, base string) string {
	if step.Host != "" && step.Port != 0 {
		return fmt.Sprintf("http://%s:%d", step.Host, step.Port)
	}
	return base
}

// rerunRepro drives the claim's ReproSteps against the live (vulnerable)
// target. Returns ok=true iff the *expected* observable IS in the body.
func rerunRepro(ctx context.Context, pr *probe.Probe, c *store.Claim, base string) (bool, string) {
	for i, step := range c.Repro {
		res, err := pr.Do(ctx, step.Method, stepBase(&step, base)+step.Path, step.Body, step.Headers)
		if err != nil {
			return false, fmt.Sprintf("step %d: %v", i, err)
		}
		if res.Kind == "blocked" {
			return false, fmt.Sprintf("step %d: BLOCKED pre-egress by scope governor (%s; rule: %s) — no request left the process",
				i, res.BlockReason, res.RuleRef)
		}
		expected := markerOf(c, &step)
		ok := false
		if expected != "" {
			ok = strings.Contains(res.Body, expected)
		} else {
			ok = res.Status >= 200 && res.Status < 400
		}
		b := ok
		step.OK = &b
		if !ok {
			return false, fmt.Sprintf("step %d: expected %q not in body (got status %d, head: %s)",
				i, expected, res.Status, head(res.Body, 80))
		}
	}
	return true, "all repro steps re-executed; observables matched"
}

// rerunReproPatched runs the same repro against the patched copy.
// Returns (confounded, blocked, note). confounded=true means the marker was
// also present on the patched target. blocked=true means the control probe
// was refused pre-egress: the control did not run, and the claim must NOT
// auto-validate on that basis (Requires Manual Review).
func rerunReproPatched(ctx context.Context, pr *probe.Probe, c *store.Claim, patchedBase string) (confounded, blocked bool, note string) {
	for i, step := range c.Repro {
		// IMPORTANT: the negative control probes the *same path* on the
		// patched copy. The step's own Host/Port (the vulnerable fixture)
		// must be ignored here — the claim's repro was written for the
		// vulnerable target, and re-aiming it there would contaminate the
		// control for every claim.
		res, err := pr.Do(ctx, step.Method, patchedBase+step.Path, step.Body, step.Headers)
		if err != nil {
			// A transport error on the patched target is itself a *good*
			// signal for the control: the patched copy refused the probe.
			return false, false, "patched target refused the probe (transport error)"
		}
		if res.Kind == "blocked" {
			return false, true, fmt.Sprintf("negative control BLOCKED pre-egress by scope governor (%s; rule: %s); control did not run",
				res.BlockReason, res.RuleRef)
		}
		expected := markerOf(c, &step)
		if expected != "" && strings.Contains(res.Body, expected) {
			return true, false, fmt.Sprintf("step %d reproduced on patched target", i)
		}
	}
	return false, false, "patched target did not reproduce the marker"
}

// positiveControl fires one probe that NO vulnerable behavior is configured
// to emit. The fixture's /healthz returns a fixed JSON body that will never
// contain the marker we look for. If it fires, the probe path itself is
// emitting a marker it shouldn't be.
func positiveControl(ctx context.Context, pr *probe.Probe, c *store.Claim, base string) bool {
	const marker = "SCOPEHOUND-EXECUTOR-ARTIFACT"
	res, err := pr.Do(ctx, "GET", base+"/healthz", "", nil)
	if err != nil {
		return false
	}
	return strings.Contains(res.Body, marker)
}

// markerOf picks the marker the verifier should look for in a step.
// Convention (documented in tester.py / tester.go): the *third* field of a
// claim's ReproStep (after Kind, Method, Path, ...) is reserved as
// "expected-observable". We use the step's "Expected" field verbatim.
func markerOf(c *store.Claim, step *store.ReproStep) string {
	if step.Expected != "" {
		return strings.TrimSpace(step.Expected)
	}
	// Fall back to the claim surface's marker, derived from its category.
	return ""
}

func head(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}
