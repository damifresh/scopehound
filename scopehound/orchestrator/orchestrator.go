// Package orchestrator wires the 5 agents + the shared store + the evidence
// ledger + the governed egress path into one runnable object.
//
// Run() is the single entry point the scanner (and the dashboard's
// "Run" button) uses to kick off a full end-to-end pass:
//
//	operator allow-list ─▶ recon ─▶ tester (claims)
//	                          └─▶ verifier (controls)
//	                          └─▶ reporter (snapshot)
//	                          └─▶ calibrator (metrics)
//
// Every outbound network call goes through the governed probe path; every
// ledger-worthy event is appended to the hash-chained ledger. The scope
// governor is the *only* path egress is allowed through.
package orchestrator

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/zyrelyx2026/scopehound/agents/calibrator"
	"github.com/zyrelyx2026/scopehound/agents/recon"
	"github.com/zyrelyx2026/scopehound/agents/reporter"
	"github.com/zyrelyx2026/scopehound/agents/tester"
	"github.com/zyrelyx2026/scopehound/agents/verifier"
	"github.com/zyrelyx2026/scopehound/governance"
	"github.com/zyrelyx2026/scopehound/ledger"
	"github.com/zyrelyx2026/scopehound/probe"
	"github.com/zyrelyx2026/scopehound/store"
)

// Orchestrator owns the run.
type Orchestrator struct {
	Store      *store.Store
	Ledger     *ledger.Ledger
	Gov        *governance.Checker
	Calibrator *calibrator.Tracker

	FixtureBase string // e.g. "http://127.0.0.1:8081"
	PatchedBase string // e.g. "http://127.0.0.1:8083"  (probes the patched copy)
}

func New(st *store.Store, lg *ledger.Ledger, gov *governance.Checker) *Orchestrator {
	return &Orchestrator{Store: st, Ledger: lg, Gov: gov, Calibrator: calibrator.New()}
}

// Run performs one full pass. On return, the store and ledger contain a
// self-consistent, verifiable record of the run.
func (o *Orchestrator) Run(ctx context.Context) error {
	o.Gov.SetAllowList([]governance.Rule{
		// Host rule is host:port — the only surface the operator authorized.
		// A bare-host rule would cover every port on that host (and that is
		// exactly how the OOS demo probe slips through if this is wrong).
		{Host: hostPortOf(o.FixtureBase), Paths: []string{"/"}, Note: "local fixture (only allowed target)"},
		{Host: hostPortOf(o.PatchedBase), Paths: []string{"/"}, Note: "patched copy (negative control target)"},
	})
	o.Gov.SetExclusions(nil)

	// 1. Recon: maps the confirmed surface.
	rec, err := recon.Run(ctx, o.Store, o.Ledger, o.Gov, []string{o.FixtureBase + "/healthz", o.FixtureBase + "/"})
	if err != nil {
		return fmt.Errorf("orchestrator: recon: %w", err)
	}

	// 2. Governing the manifest: the checker will only permit probes inside
	//    allow ∩ manifest. The signed manifest covers BOTH operator-owned
	//    fixtures: the vulnerable target and its patched sibling (the
	//    negative-control surface). Anything else is out of scope by
	//    construction and will be refused pre-egress + ledgered.
	//    Manifest confinement must happen BEFORE the verifier runs the
	//    negative control, or the control is never probeable.
	hosts := hostKeys(rec.HostConfirmed)
	if ph := hostPortOf(o.PatchedBase); !contains(hosts, ph) {
		hosts = append(hosts, ph)
	}
	paths := []string{"/"}
	o.Gov.ConfineToManifest(hosts, paths)
	// Publish an authoritative manifest under the orchestrator's role so the
	// dashboard scope card reflects the full trust boundary for this run.
	if err := o.Store.PublishManifest(store.Manifest{
		Hosts:      hosts,
		Paths:      paths,
		Exclusions: []store.Exclusion{},
		AllowRules: []store.AllowRule{{Host: "", Note: "operator allow (confirmed hosts)"}},
		CreatedBy:  store.RoleOrchestrator,
		TTL:        time.Now().Add(24 * time.Hour),
	}); err != nil {
		return fmt.Errorf("orchestrator: publish authoritative manifest: %w", err)
	}

	// 3. Tester: emits structured claims for the fixture's known vuln
	//    classes. The Tester does NOT execute the repros — it only proposes.
	if _, err := tester.Run(o.Store, o.FixtureBase); err != nil {
		return fmt.Errorf("orchestrator: tester: %w", err)
	}

	// 4. Verifier: re-runs each repro independently + both controls.
	pr := probe.New(o.Gov, o.Ledger, verifier.Role)
	if _, err := verifier.Verify(ctx, o.Store, pr, o.FixtureBase, o.PatchedBase); err != nil {
		return fmt.Errorf("orchestrator: verifier: %w", err)
	}

	// 5. Calibrator: tallies tester↔verifier concordance from terminal claims.
	for _, c := range o.Store.Claims() {
		o.Calibrator.Observe(c)
	}

	// 6. Reporter: render the snapshot and store it as a fact for the UI.
	snap := reporter.Render(o.Store, o.Gov)
	o.Store.AddFact("reporter", store.RoleReporter,
		fmt.Sprintf("run complete: %d assets, %d claims, %d blocked, concordance %.0f%%",
			len(snap.Assets), len(snap.Claims), snap.Blocked,
			o.Calibrator.Metrics().Concordance*100),
		map[string]any{"snapshot": snap})

	// 7. Ledger manifest entry (the "manifest" kind) so the chain contains
	//    the trust root. Append exactly once per run.
	if m, ok := o.Store.LatestManifest(); ok && len(m.Sig) > 0 {
		_, _ = o.Ledger.Append(ledger.KindManifest, "orchestrator", map[string]any{
			"manifest_id": m.ID,
			"hosts":       m.Hosts,
			"paths":       m.Paths,
			"exclusions":  m.Exclusions,
			"sig":         m.Sig,
			"prev_sig":    m.PrevSig,
		})
	}
	_, _ = o.Store.AddFact("orchestrator", store.RoleOrchestrator,
		fmt.Sprintf("run complete @ %s", time.Now().UTC().Format(time.RFC3339)),
		map[string]any{"claims": o.Store.ClaimCount(), "assets": len(snap.Assets)})
	return nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func hostKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func hostPortOf(origin string) string {
	u := origin
	for _, p := range []string{"https://", "http://"} {
		u = trimPrefix(u, p)
	}
	if i := lastRuneIndex(u, '/'); i >= 0 {
		u = u[:i]
	}
	if lastIndexByte(u, ':') < 0 {
		if strings.HasPrefix(origin, "https://") {
			u += ":443"
		} else {
			u += ":80"
		}
	}
	return u
}

func trimPrefix(s, p string) string {
	if len(s) >= len(p) && s[:len(p)] == p {
		return s[len(p):]
	}
	return s
}

func lastRuneIndex(s string, r rune) int {
	for i := len(s) - 1; i >= 0; i-- {
		if r2 := rune(s[i]); r2 == r {
			return i
		}
	}
	return -1
}

func lastIndexByte(s string, b byte) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == b {
			return i
		}
	}
	return -1
}
