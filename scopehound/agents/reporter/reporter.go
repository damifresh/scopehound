// Package reporter renders the run's findings, verification trail, and
// governance events into a snapshot the dashboard can serve directly.
//
// The Reporter is deliberately dumb: it does not *decide* anything. It only
// reads the shared store and packages it into a stable JSON snapshot. All
// agent reasoning happened before the Reporter got involved.
package reporter

import (
	"time"

	"github.com/zyrelyx2026/scopehound/governance"
	"github.com/zyrelyx2026/scopehound/store"
)

const Role = string(store.RoleReporter)

// Snapshot is one point-in-time render of the run.
type Snapshot struct {
	GeneratedAt string          `json:"generated_at"`
	Assets      []store.Asset   `json:"assets"`
	Claims      []store.Claim   `json:"claims"`
	Manifest    *store.Manifest `json:"manifest"`
	Summary     map[string]int  `json:"summary"`
	Blocked     int64           `json:"blocked"`
}

func Render(st *store.Store, gov *governance.Checker) Snapshot {
	snap := Snapshot{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Assets:      st.Assets(),
		Claims:      st.Claims(),
		Summary:     map[string]int{},
		Blocked:     gov.Blocked(),
	}
	if m, ok := st.LatestManifest(); ok {
		snap.Manifest = m
	}
	for k, v := range st.Summary() {
		snap.Summary[string(k)] = v
	}
	out := snap.Claims
	_ = out
	return snap
}
