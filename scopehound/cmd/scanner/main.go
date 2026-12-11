// scanner is SCOPEHOUND's control-plane HTTP server.
//
// Endpoints:
//
//	GET  /healthz        — liveness (Render health probe)
//	POST /run            — start a full orchestrated pass; 202 + {"run": id}
//	GET  /run/{id}       — snapshot for one run (falls back to latest)
//	GET  /status         — dashboard shape: run + status + snapshot + chain
//	GET  /ledger/verify  — re-hash the chain, return the tip
//	GET  /ledger         — list all ledger entries
//	GET  /report         — human-readable final report (text)
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/zyrelyx2026/scopehound/governance"
	"github.com/zyrelyx2026/scopehound/ledger"
	"github.com/zyrelyx2026/scopehound/orchestrator"
	"github.com/zyrelyx2026/scopehound/store"
)

const version = "0.1.0"

type runRecord struct {
	ID          string    `json:"id"`
	StartedAt   time.Time `json:"started_at"`
	CompletedAt time.Time `json:"completed_at,omitempty"`
	Status      string    `json:"status"` // running | done | error
	Err         string    `json:"error,omitempty"`
}

func main() {
	port := "8082"
	if p := os.Getenv("PORT"); p != "" {
		port = p
	}
	dataDir := envOr("DATA_DIR", "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		fatal("data dir: %v", err)
	}
	ledgerPath := envOr("LEDGER_PATH", filepath.Join(dataDir, "ledger.jsonl"))
	lg, err := ledger.New(ledgerPath)
	if err != nil {
		fatal("open ledger: %v", err)
	}

	st := store.New()
	gov := governance.New()
	fixtureBase := envOr("FIXTURE_BASE", "http://127.0.0.1:8081")
	patchedBase := envOr("PATCHED_BASE", "http://127.0.0.1:8083")

	orch := orchestrator.New(st, lg, gov)
	orch.FixtureBase = fixtureBase
	orch.PatchedBase = patchedBase

	var mtl sync.Mutex
	var runs map[string]*runRecord
	var lastRunID string
	if runs == nil {
		runs = map[string]*runRecord{}
	}

	mux := http.NewServeMux()

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true, "service": "scopehound-scanner", "version": version})
	})

	mux.HandleFunc("/run", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		mtl.Lock()
		id := fmt.Sprintf("run-%d", len(runs)+1)
		runs[id] = &runRecord{ID: id, StartedAt: time.Now().UTC(), Status: "running"}
		lastRunID = id
		mtl.Unlock()

		go func(id string) {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
			defer cancel()
			if err := orch.Run(ctx); err != nil {
				mtl.Lock()
				runs[id].Status = "error"
				runs[id].Err = err.Error()
				mtl.Unlock()
				_ = lg.AppendErr(err, "orchestrator", map[string]any{"event": "run.error", "run": id})
				return
			}
			mtl.Lock()
			runs[id].Status = "done"
			runs[id].CompletedAt = time.Now().UTC()
			mtl.Unlock()
			_, _ = lg.Append(ledger.KindMeta, "scanner", map[string]any{"event": "run.complete", "run": id})
		}(id)

		writeJSON(w, 202, map[string]any{"run": id, "status": "running"})
	})

	// /run/{id} — dashboard-facing snapshot for one run (falls back to latest).
	mux.HandleFunc("/run/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/run/")
		mtl.Lock()
		rec, ok := runs[id]
		if !ok {
			rec = lookupRun(runs, id)
		}
		mtl.Unlock()
		out := statusJSON(rec, st, gov, lg)
		if rec == nil {
			out["error"] = "no run found: " + id
			writeJSON(w, 404, out)
			return
		}
		writeJSON(w, 200, out)
	})

	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		mtl.Lock()
		rec := lookupRun(runs, lastRunID)
		mtl.Unlock()
		if rec == nil {
			writeJSON(w, 200, map[string]any{
				"run": "—", "status": "idle",
				"snapshot": snapshotJSON(st, gov), "chain": chainJSON(lg),
			})
			return
		}
		writeJSON(w, 200, statusJSON(rec, st, gov, lg))
	})

	mux.HandleFunc("/ledger/verify", func(w http.ResponseWriter, r *http.Request) {
		res, err := lg.Replay()
		status := 200
		if err != nil {
			status = http.StatusConflict
		}
		writeJSON(w, status, chainJSONResult(res, err))
	})

	mux.HandleFunc("/ledger", func(w http.ResponseWriter, r *http.Request) {
		entries, err := lg.Entries()
		if err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"count": len(entries), "entries": entries})
	})

	mux.HandleFunc("/report", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(renderReport(st, gov, lg)))
	})

	fmt.Fprintf(os.Stderr, "scanner listening on :%s (fixture=%s patched=%s ledger=%s)\n",
		port, fixtureBase, patchedBase, ledgerPath)
	if err := http.ListenAndServe(":"+port, mux); err != nil {
		fatal("serve: %v", err)
	}
}

// ---- dashboard JSON contract (the keys the UI's JS reads are the contract) ----

// statusJSON: {"run","status","started_at","completed_at","blocked",
//
//	"concordance","snapshot","chain"}
func statusJSON(rec *runRecord, st *store.Store, gov *governance.Checker, lg *ledger.Ledger) map[string]any {
	out := map[string]any{
		"run":      "—",
		"status":   "idle",
		"snapshot": snapshotJSON(st, gov),
		"chain":    chainJSON(lg),
	}
	if rec != nil {
		out["run"] = rec.ID
		out["status"] = rec.Status
		out["started_at"] = rec.StartedAt.Format(time.RFC3339)
		if !rec.CompletedAt.IsZero() {
			out["completed_at"] = rec.CompletedAt.Format(time.RFC3339)
		}
		if rec.Err != "" {
			out["error"] = rec.Err
		}
	}
	return out
}

// snapshotJSON: the run's point-in-time view. Keys:
//
//	assets, claims, assets_found, manifest, summary, blocked, concordance
func snapshotJSON(st *store.Store, gov *governance.Checker) map[string]any {
	summary := map[string]int{}
	claims := st.Claims()
	for _, c := range claims {
		summary[string(c.Status)]++
	}
	validated := summary[string(store.StatusValidated)]
	out := map[string]any{
		"generated_at": time.Now().UTC().Format(time.RFC3339),
		"assets":       st.Assets(),
		"claims":       claims,
		"summary":      summary,
		"blocked":      gov.Blocked(),
		"manifest":     nil,
	}
	if m, ok := st.LatestManifest(); ok {
		out["manifest"] = m
	}
	if len(claims) > 0 {
		out["concordance"] = float64(validated) / float64(len(claims))
	} else {
		out["concordance"] = 0.0
	}
	return out
}

func chainJSON(lg *ledger.Ledger) map[string]any {
	res, err := lg.Replay()
	return chainJSONResult(res, err)
}

func chainJSONResult(res *ledger.ChainResult, err error) map[string]any {
	if err != nil && res != nil {
		return map[string]any{
			"ok": false, "error": err.Error(),
			"entries": res.Entries, "root_hash": res.RootHash,
			"tip_hash": res.TipHash, "prev_mismatch_at": res.PrevMismatchAt,
		}
	}
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	if res == nil {
		return map[string]any{"ok": true, "entries": 0}
	}
	return map[string]any{
		"ok": res.OK, "entries": res.Entries,
		"root_hash": res.RootHash, "tip_hash": res.TipHash,
		"prev_mismatch_at": res.PrevMismatchAt,
	}
}

func lookupRun(runs map[string]*runRecord, id string) *runRecord {
	if r, ok := runs[id]; ok {
		return r
	}
	// Fall back to the latest run (by id suffix order is not reliable; use
	// insertion-ordered map — Go maps don't guarantee order, so keep a list:
	// simplest correct thing is to return the latest completed/running run.
	// For the demo's scale (a handful of runs) linear scan is fine.
	var best *runRecord
	for _, r := range runs {
		if best == nil || r.StartedAt.After(best.StartedAt) {
			best = r
		}
	}
	return best
}

func snapshotForRun(rec *runRecord, st *store.Store, gov *governance.Checker) map[string]any {
	return snapshotJSON(st, gov)
}

// renderReport is a short human-readable summary (text).
func renderReport(st *store.Store, gov *governance.Checker, lg *ledger.Ledger) string {
	var b strings.Builder
	b.WriteString("# SCOPEHOUND — run report\n\n")
	b.WriteString("Generated: " + time.Now().UTC().Format(time.RFC3339) + "\n\n")
	if m, ok := st.LatestManifest(); ok {
		fmt.Fprintf(&b, "Scope (signed manifest %s): hosts %v, exclusions %d\n", m.ID, m.Hosts, len(m.Exclusions))
	} else {
		b.WriteString("Scope: (no manifest)\n")
	}
	fmt.Fprintf(&b, "Assets observed: %d\n\n", st.AssetCount())
	b.WriteString("## Claims\n\n")
	for _, c := range st.Claims() {
		fmt.Fprintf(&b, "### %s  [%s]  —  %s\n", c.ID, c.Category, c.Status)
		fmt.Fprintf(&b, "  surface: %s\n  text   : %s\n", c.Surface, c.Text)
		if c.VerifyNote != "" {
			fmt.Fprintf(&b, "  verify : %s\n", c.VerifyNote)
		}
		for i, step := range c.Repro {
			okStr := "not-run"
			if step.OK != nil {
				if *step.OK {
					okStr = "ok"
				} else {
					okStr = "fail"
				}
			}
			url := step.Path
			if step.Host != "" || step.Port != 0 {
				url = fmt.Sprintf("http://%s:%d%s", step.Host, step.Port, step.Path)
			}
			fmt.Fprintf(&b, "  step %d: %s %s\n          expected: %q\n          result  : %s\n",
				i, step.Method, url, step.Expected, okStr)
		}
		b.WriteString("\n")
	}
	if res, err := lg.Replay(); err == nil {
		fmt.Fprintf(&b, "## Ledger\n\nChain ok=%v. %d entries. Tip %s.\n\n", res.OK, res.Entries, short(res.TipHash))
	}
	fmt.Fprintf(&b, "Governance: %d action(s) blocked pre-egress.\n", gov.Blocked())
	return b.String()
}

func short(h string) string {
	if len(h) > 12 {
		return h[:12] + "…"
	}
	return h
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func fatal(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "scanner: "+format+"\n", a...)
	os.Exit(1)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
