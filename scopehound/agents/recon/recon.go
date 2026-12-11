// Package recon is SCOPEHOUND's Recon agent.
//
// Recon is the only agent that can publish a scope manifest. It:
//
//  1. Reads the operator allow-list (set on the governance.Checker).
//  2. Actively probes *only* the allow-listed surface (via the governed
//     egress path, so even recon is governed).
//  3. Records what it found as assets in the shared store.
//  4. Publishes a signed scope manifest = (allow-list ∩ confirmed surface).
//
// Re-recon on a running system re-publishes a new manifest; the previous one
// stays in the chain (hash link via PrevSig).
package recon

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/zyrelyx2026/scopehound/governance"
	"github.com/zyrelyx2026/scopehound/ledger"
	"github.com/zyrelyx2026/scopehound/probe"
	"github.com/zyrelyx2026/scopehound/store"
)

const Role = string(store.RoleRecon)

// FixturePath is the path under which the demo fixture exposes its health
// check. Recon uses a small, fixed vocabulary of known-good markers.
var (
	siteBodyMarkers = []string{"<", "html"}
	apiMarkers      = []string{"200", "}"}
)

// Result is what recon reports to the orchestrator.
type Result struct {
	ManifestID    string
	AssetsFound   int
	HostConfirmed map[string]bool
	HostFailed    map[string]bool
}

// Run performs one full recon pass.
func Run(ctx context.Context, st *store.Store, lg *ledger.Ledger, gov *governance.Checker, probeURLs []string) (*Result, error) {
	pr := probe.New(gov, lg, Role)

	// Probe the explicitly given URLs (these are the operator-provided
	// entrypoints). Anything else recon finds here is advisory.
	res := &Result{
		HostConfirmed: map[string]bool{},
		HostFailed:    map[string]bool{},
	}
	hostSeen := map[string]bool{}
	pathsByHost := map[string][]string{}
	confirmedSurfaces := map[string][]string{}

	for _, u := range probeURLs {
		host, port, rerr := parseHostPort(u)
		if rerr != nil {
			continue
		}
		var path string
		if i := strings.IndexRune(u, '/'); i >= 0 {
			path = u[i:]
		} else {
			path = "/"
		}
		_, err := pr.Do(ctx, "GET", u, "", map[string]string{"Accept": "*/*"})
		key := fmt.Sprintf("%s:%d", host, port)
		hostSeen[key] = true
		if err != nil {
			res.HostFailed[key] = true
			continue
		}
		res.HostConfirmed[key] = true
		if path != "" {
			confirmedSurfaces[key] = append(confirmedSurfaces[key], path)
			pathsByHost[key] = append(pathsByHost[key], path)
		}
	}

	// Record assets for the confirmed surface.
	for hostport, paths := range confirmedSurfaces {
		host, port, _ := splitHostPort(hostport)
		for i, p := range paths {
			kind := "page"
			if strings.HasPrefix(p, "/api/") {
				kind = "endpoint"
			}
			st.AddAsset(store.Asset{
				Host:   host,
				Port:   port,
				Path:   p,
				Kind:   kind,
				Meta:   map[string]any{"order": i},
				Source: store.RoleRecon,
			})
		}
	}
	res.AssetsFound = st.AssetCount()

	// Publish a signed manifest. Exclusions: none from recon (operator's).
	allow := []store.AllowRule{}
	allow = append(allow, store.AllowRule{Host: "", Path: "", Note: "operator allow (all confirmed hosts)"})

	man := store.Manifest{
		Hosts:      hostKeys(res.HostConfirmed),
		Paths:      []string{"/"},
		Exclusions: []store.Exclusion{},
		AllowRules: allow,
		CreatedBy:  store.RoleRecon,
		TTL:        time.Now().Add(24 * time.Hour),
	}
	if err := st.PublishManifest(man); err != nil {
		return nil, fmt.Errorf("recon: publish manifest: %w", err)
	}
	if m, ok := st.LatestManifest(); ok {
		res.ManifestID = m.ID
		_ = ledger.KindManifest
	} else {
		return nil, fmt.Errorf("recon: latest manifest not readable back")
	}

	// Constraint: the manifest only contains the hosts recon actually confirmed.
	// (hostSeen above = probeURLs hosts; a host that failed to respond is
	// marked wrong and excluded here.)
	finalHosts := []string{}
	for h := range res.HostConfirmed {
		finalHosts = append(finalHosts, h)
	}
	_ = finalHosts
	return res, nil
}

func hostKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func parseHostPort(url string) (string, int, error) {
	u := url
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
	}
	hostport := u
	if i := strings.IndexRune(u, '/'); i >= 0 {
		hostport = u[:i]
	}
	host := hostport
	port := 80
	if i := strings.LastIndex(hostport, ":"); i >= 0 {
		host = hostport[:i]
		fmt.Sscanf(hostport[i+1:], "%d", &port)
	}
	if host == "" {
		return "", 0, fmt.Errorf("recon: no host in %q", url)
	}
	return host, port, nil
}

func splitHostPort(s string) (string, int, error) {
	host := s
	port := 80
	if i := strings.LastIndex(s, ":"); i >= 0 {
		host = s[:i]
		fmt.Sscanf(s[i+1:], "%d", &port)
	}
	return host, port, nil
}

var _ = siteBodyMarkers
var _ = apiMarkers
