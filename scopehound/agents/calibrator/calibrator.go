// Package calibrator tracks the tester↔verifier concordance rate over time
// and exposes it as a first-class metric on the dashboard.
//
// The number we care about: of claims the Tester produced, what fraction
// survived independent verification? A *low* concordance rate means the
// Tester is over-claiming; a *high* one means the Tester is sound. We
// surface both the raw count and the ratio, so a judge can see the
// self-verification actually holding on this run, not just the final
// "we found N vulns" headline.
package calibrator

import (
	"sync"

	"github.com/zyrelyx2026/scopehound/store"
)

const Role = string(store.RoleCalibrator)

// Tracker accumulates per-run agreement metrics.
type Tracker struct {
	mu        sync.Mutex
	tested    int // claims the Tester produced
	validated int // claims that survived verification
	demoted   int // claims the Verifier demoted
}

func New() *Tracker {
	return &Tracker{}
}

// Observe is called once per claim as it reaches a terminal status.
func (t *Tracker) Observe(c store.Claim) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.tested++
	switch c.Status {
	case store.StatusValidated:
		t.validated++
	case store.StatusFalsePositive:
		t.demoted++
	}
}

// Metrics is the dashboard-facing shape.
type Metrics struct {
	ClaimsTotal int     `json:"claims_total"`
	Validated   int     `json:"validated"`
	Demoted     int     `json:"demoted"`
	Concordance float64 `json:"concordance"`
}

func (t *Tracker) Metrics() Metrics {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := Metrics{
		ClaimsTotal: t.tested,
		Validated:   t.validated,
		Demoted:     t.demoted,
	}
	if t.tested > 0 {
		out.Concordance = float64(t.validated) / float64(t.tested)
	}
	return out
}
