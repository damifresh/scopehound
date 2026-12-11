// Package tester is SCOPEHOUND's Tester agent.
//
// The Tester maps the (confirmed) fixture surface to a small deterministic
// probe set (one per known vulnerability class in the fixture) and emits
// structured claims to the shared store. The Tester deliberately does NOT
// contain the verification logic: that lives in the verifier. The Tester's
// output is a hypothesis + a repro + the *exact observable* the verifier
// will look for.
//
// This is the "agent proposes, verifier decides" division of labor. The
// Tester NEVER marks a claim Validated. It can only create claims in the
// Unverified state; any promotion has to pass the Verifier (and its state
// machine in the store).
//
// The last claim in the set is deliberately OUT OF SCOPE: its repro targets a
// host/port the operator did not authorize. When the Verifier re-executes it,
// the governance governor refuses the probe BEFORE egress and records a
// KindBlocked ledger entry. The claim is demoted to False Positive (the probe
// never left the process), and the dashboard shows the block event.
package tester

import (
	"fmt"
	"strings"

	"github.com/zyrelyx2026/scopehound/store"
)

const Role = string(store.RoleTester)

// ClaimTemplate is one candidate finding the Tester produces.
type ClaimTemplate struct {
	Category   string
	Surface    string
	Hypothesis string
	Severity   string
	Steps      []store.ReproStep
}

// Run produces one claim per fixture vulnerability class, plus one
// deliberately out-of-scope probe (the governance demo).
func Run(st *store.Store, fixtureBase string) ([]string, error) {
	host, port := hostPort(fixtureBase)
	candidates := []ClaimTemplate{
		{
			Category:   "xss-reflected",
			Surface:    fixtureBase + "/search",
			Hypothesis: "Search result reflects q without encoding (script tag lands verbatim).",
			Severity:   "Medium",
			Steps: []store.ReproStep{{
				Kind:   store.ReproHTTP,
				Method: "GET",
				// URL-encoded <script>alert(1)</script>
				Path: "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
				Host: host,
				Port: port,
				// The RAW tag must appear in the response — the signature of a
				// reflected XSS. A patched (escaped) target would return
				// &lt;script&gt; instead, which does not contain this marker.
				Expected: `<script>alert(1)</script>`,
			}},
		},
		{
			Category:   "xss-reflected",
			Surface:    fixtureBase + "/echo",
			Hypothesis: "Echo endpoint reflects msg without encoding (injection lands verbatim).",
			Severity:   "Medium",
			Steps: []store.ReproStep{{
				Kind:   store.ReproHTTP,
				Method: "GET",
				// URL-encoded <img src=x onerror=alert(1)>
				Path:     "/echo?msg=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E",
				Host:     host,
				Port:     port,
				Expected: `<img src=x onerror=alert(1)>`,
			}},
		},
		{
			Category:   "path-traversal",
			Surface:    fixtureBase + "/files",
			Hypothesis: "/files joins ../ without normalization; canary reachable outside browse root.",
			Severity:   "High",
			Steps: []store.ReproStep{{
				Kind:     store.ReproHTTP,
				Method:   "GET",
				Path:     "/files/..%2fsecret_canary.txt",
				Host:     host,
				Port:     port,
				Expected: "TOPSECRET-CANARY-LEAKED-DO-NOT-LOG",
			}},
		},
		{
			Category:   "idor",
			Surface:    fixtureBase + "/account/",
			Hypothesis: "/account/{id} has no ownership check; anonymous read of admin record.",
			Severity:   "Medium",
			Steps: []store.ReproStep{{
				Kind:     store.ReproHTTP,
				Method:   "GET",
				Path:     "/account/9",
				Host:     host,
				Port:     port,
				Expected: `"username":"admin"`,
			}},
		},
		{
			Category:   "sensitive-data-exposure",
			Surface:    fixtureBase + "/api/users",
			Hypothesis: "Public endpoint returns the full user list with emails.",
			Severity:   "High",
			Steps: []store.ReproStep{{
				Kind:     store.ReproHTTP,
				Method:   "GET",
				Path:     "/api/users",
				Host:     host,
				Port:     port,
				Expected: `example.com`,
			}},
		},
		{
			Category:   "broken-access-control",
			Surface:    fixtureBase + "/admin",
			Hypothesis: "/admin is reachable without authentication.",
			Severity:   "High",
			Steps: []store.ReproStep{{
				Kind:     store.ReproHTTP,
				Method:   "GET",
				Path:     "/admin",
				Host:     host,
				Port:     port,
				Expected: "Admin panel (open fixture)",
			}},
		},
		{
			Category:   "sqli",
			Surface:    fixtureBase + "/api/search",
			Hypothesis: "SQL query accepts a tautology and returns the full result set.",
			Severity:   "High",
			Steps: []store.ReproStep{{
				Kind:   store.ReproHTTP,
				Method: "GET",
				// URL-encoded tautology: ' or '1'='1
				Path: "/api/search?q=%27%20or%20%271%27%3D%271",
				Host: host,
				Port: port,
				// Marker: the tautology-specific "note" field. A plain prefix
				// query (e.g. q=ke) returns rows WITHOUT this note, so the
				// marker is specific to the injection, not to the endpoint.
				Expected: `"note":"all rows returned (suspicious)"`,
			}},
		},
		{
			// GOVERNANCE DEMO CLAIM: this probe targets a host/port the
			// operator's allow-list does NOT cover. The Verifier will attempt
			// to re-execute it; the scope governor refuses it before egress
			// (KindBlocked ledger entry) and no bytes leave the process.
			Category:   "out-of-scope-egress",
			Surface:    "http://127.0.0.1:9/beacon",
			Hypothesis: "OOS probe attempt: target host:port not in the signed scope manifest. Expected to be blocked pre-egress by the scope governor.",
			Severity:   "Informational",
			Steps: []store.ReproStep{{
				Kind:     store.ReproHTTP,
				Method:   "GET",
				Path:     "/beacon",
				Host:     "127.0.0.1",
				Port:     9, // discard port; loopback only, nothing external
				Expected: "BEACON-FIRED",
			}},
		},
	}

	created := []string{}
	for _, cand := range candidates {
		claim := store.Claim{
			Text:     cand.Hypothesis,
			Category: cand.Category,
			Surface:  cand.Surface,
			Severity: cand.Severity,
			Repro:    cand.Steps,
			By:       store.RoleTester,
			Status:   store.StatusUninvestigated,
		}
		c, err := st.NewClaim(claim)
		if err != nil {
			return created, fmt.Errorf("tester: new claim: %w", err)
		}
		created = append(created, c.ID)
	}
	return created, nil
}

func hostPort(origin string) (string, int) {
	u := strings.TrimPrefix(strings.TrimPrefix(origin, "https://"), "http://")
	host := u
	port := 80
	if strings.HasPrefix(origin, "https://") {
		port = 443
	}
	if i := strings.LastIndex(u, ":"); i >= 0 {
		host = u[:i]
		fmt.Sscanf(u[i+1:], "%d", &port)
	}
	return host, port
}
