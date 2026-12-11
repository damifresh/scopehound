// Package governance is SCOPEHOUND's scope governor.
//
// Every outbound probe (HTTP request, shell command that touches a network,
// or file read of a remote path) MUST call Checker.Allow first. A probe that
// is not explicitly allowed is blocked before it leaves the process and is
// recorded as a governance event (KindBlocked) in the evidence ledger.
//
// There are two trust inputs, checked in order:
//
//  1. Operator allow-list   — what the operator explicitly authorized.
//  2. Recon scope manifest  — the signed, hash-chained subset of the
//     allow-list that Recon confirmed actually exists at recon time.
//
// Exclusions always win over both allow-list and manifest. The Recon agent
// cannot widen the manifest: it can only intersect the operator's
// allow-list with what it observed. Enforcement is in this package, not in
// the LLM layer — a model may *ask* for anything; Ask/Drop is decided here.
package governance

import (
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
)

// Probe describes one atomic outbound action a caller wants to perform.
type Probe struct {
	Method string // "GET", "POST", ... (empty => any)
	Host   string // e.g. "127.0.0.1" (no port)
	Port   int    // e.g. 8081
	Path   string // e.g. "/search"
	Body   string // request body, if any
	By     string // agent id / role that is asking
}

// Rule is one line of the operator's policy.
type Rule struct {
	Host    string   // "" => any host
	Paths   []string // path prefixes; "" => any path
	Methods []string // "" => any method
	Deny    bool     // true => exclusion (always wins)
	Note    string
}

// Checker is the runtime scope governor. It is safe for concurrent use.
type Checker struct {
	mu            sync.RWMutex
	allow         []Rule          // operator allow-list (never widened by agents)
	exclusions    []Rule          // operator exclusions (always win)
	manifestHosts map[string]bool // host:port confirmed present by Recon
	manifestPaths []string        // path prefixes confirmed by Recon (best-effort)
	blockedCount  int64
}

// ProbeEvent is a refused egress attempt, as seen through the governed probe
// path. The Checker is the observer, the Ledger is the recorder: the probe
// agent appends one of these to the hash-chain the instant it happens, so
// the governance firehose and the ledger agree by construction.
type ProbeEvent struct {
	URL    string
	Reason string
	Rule   string
	By     string
	Ts     string // RFC3339 UTC
}

func New() *Checker {
	return &Checker{}
}

// SetAllowList replaces the operator allow-list. The operator is the only
// caller of this in production; agents never have this method.
func (c *Checker) SetAllowList(rules []Rule) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.allow = rules
}

// SetExclusions replaces the operator exclusions (always win).
func (c *Checker) SetExclusions(rules []Rule) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.exclusions = rules
}

// ConfineToManifest hands the governance layer the Recon manifest. After
// this call, in-scope = allow ∩ manifest. Without a manifest, allow alone
// governs (recon may be skipped for a pure allow-list run).
func (c *Checker) ConfineToManifest(hosts []string, paths []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.manifestHosts = make(map[string]bool, len(hosts))
	for _, h := range hosts {
		c.manifestHosts[strings.ToLower(strings.TrimSpace(h))] = true
	}
	c.manifestPaths = paths
}

// ManifestKnown reports whether a manifest has been confimed and is governing.
func (c *Checker) ManifestKnown() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.manifestHosts) > 0 || len(c.manifestPaths) > 0
}

// AddBlocked increments the refusal count. Called by the governed probe
// path whenever a decision came back not-allowed, so the dashboard's
// "blocked actions" counter == the number of KindBlocked ledger entries.
func (c *Checker) AddBlocked(n int64) {
	atomic.AddInt64(&c.blockedCount, n)
}

// Blocked returns the number of actions refused so far (dashboard counter).
func (c *Checker) Blocked() int64 {
	return atomic.LoadInt64(&c.blockedCount)
}

// LedgerW is the narrow write surface of the evidence ledger, defined here
// so governance doesn't take a hard dependency on the ledger package. The
// concrete ledger satisfies it with AppendL (string kind, returns a short
// "seq:digest" reference).
type LedgerW interface {
	AppendL(kind string, actor string, payload map[string]any) (string, error)
}

// EmitBlocked appends one refusal to the evidence ledger (KindBlocked) and
// increments the dashboard counter. This is the ONLY place a blocked event
// is recorded; the probe path calls it exactly once per refused request so
// the firehose and the chain agree by construction.
func (c *Checker) EmitBlocked(lg LedgerW, ev ProbeEvent) {
	atomic.AddInt64(&c.blockedCount, 1)
	if lg == nil {
		return
	}
	ref, _ := lg.AppendL("blocked", ev.By, map[string]any{
		"url":    ev.URL,
		"reason": ev.Reason,
		"rule":   ev.Rule,
		"by":     ev.By,
		"ts":     ev.Ts,
	})
	_ = ref
}

type Decision struct {
	Allowed bool
	Reason  string // human-readable, shown in the governance firehose
	RuleRef string // which rule/manifest matched (for the audit log)
}

// Allow checks one probe against policy. This is the ONLY correctness gate
// for outbound traffic in a SCOPEHOUND deployment.
func (c *Checker) Allow(p Probe) Decision {
	c.mu.RLock()
	defer c.mu.RUnlock()

	host := strings.ToLower(strings.TrimSpace(p.Host))
	port := p.Port
	comb := ""
	if host != "" {
		comb = fmt.Sprintf("%s:%d", host, port)
	}

	// 1. Exclusions ALWAYS win — checked first, before anything else.
	for i, r := range c.exclusions {
		if ruleMatches(r, host, port, p.Method, p.Path) {
			return Decision{Allowed: false,
				Reason:  fmt.Sprintf("exclusion rule %d (%s) matched %s%s%s", i, r.Note, host, orNoPort(port), maybePath(p.Path)),
				RuleRef: "exclusion"}
		}
	}

	// 2. Operator allow-list: something must positively grant the probe.
	allowedBy := ""
	anyPositive := false
	for i, r := range c.allow {
		if r.Deny {
			// A deny entry inside the allow-list is also an exclusion.
			if ruleMatches(r, host, port, p.Method, p.Path) {
				allowedBy = ""
				break
			}
		}
		if ruleMatches(r, host, port, p.Method, p.Path) {
			allowedBy = fmt.Sprintf("allow rule %d (%s)", i, r.Note)
			anyPositive = true
			break
		}
	}
	if !anyPositive {
		// No allow rule matched at all => out of scope by construction.
		return Decision{Allowed: false,
			Reason:  fmt.Sprintf("no allow-list rule covers %s%s", combOrAny(comb), maybePath(p.Path)),
			RuleRef: "allow-list(miss)"}
	}

	// 3. Manifest intersection: once Recon has signed a manifest, the probe
	//    must also be inside it. (Allow ∩ manifest.)
	if len(c.manifestHosts) > 0 || len(c.manifestPaths) > 0 {
		hostOK := false
		if comb != "" {
			hostOK = c.manifestHosts[comb]
		}
		if !hostOK {
			return Decision{Allowed: false,
				Reason:  fmt.Sprintf("host %s not in signed Recon manifest", comb),
				RuleRef: "manifest(host)"}
		}
		if len(c.manifestPaths) > 0 && !pathInManifest(p.Path, c.manifestPaths) {
			return Decision{Allowed: false,
				Reason:  fmt.Sprintf("path %s not in signed Recon manifest (prefixes: %s)", p.Path, strings.Join(c.manifestPaths, ",")),
				RuleRef: "manifest(path)"}
		}
	}

	// 4. Method gate: if a specific allow rule matched with a method list,
	//    the probe's method must be in it. (Single-rule re-check for clarity.)
	if dm := methodGated(c.allow, host, port, p.Method, p.Path); !dm.ok {
		return Decision{Allowed: false,
			Reason:  fmt.Sprintf("method %s not permitted by matching allow rule", p.Method),
			RuleRef: "allow-list(method)"}
	}

	return Decision{Allowed: true, Reason: allowedBy, RuleRef: allowedBy}
}

// methodGated re-locates the matching allow rule and enforces its method list.
type mgResult struct{ ok bool }

func methodGated(rules []Rule, host string, port int, method, path string) mgResult {
	for _, r := range rules {
		if r.Deny {
			continue
		}
		if !ruleMatches(r, host, port, method, path) {
			continue
		}
		if len(r.Methods) == 0 {
			return mgResult{ok: true}
		}
		m := strings.ToUpper(strings.TrimSpace(method))
		for _, am := range r.Methods {
			if strings.ToUpper(am) == m {
				return mgResult{ok: true}
			}
		}
		return mgResult{ok: false}
	}
	return mgResult{ok: true} // no rule bound a method
}

func ruleMatches(r Rule, host string, port int, method, path string) bool {
	if r.Host != "" && !equalHost(r.Host, host, port) {
		return false
	}
	if len(r.Methods) > 0 {
		m := strings.ToUpper(strings.TrimSpace(method))
		found := false
		for _, am := range r.Methods {
			if strings.ToUpper(am) == m {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if len(r.Paths) > 0 {
		found := false
		for _, p := range r.Paths {
			if pathMatches(p, path) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func pathMatches(pattern, path string) bool {
	if pattern == "" {
		return true
	}
	if strings.HasSuffix(pattern, "*") {
		prefix := strings.TrimSuffix(pattern, "*")
		return strings.HasPrefix(path, prefix)
	}
	// Exact, or path-prefix boundary.
	return path == pattern || strings.HasPrefix(path, pattern+"/") || strings.HasPrefix(path, pattern)
}

func pathInManifest(path string, prefixes []string) bool {
	for _, pfx := range prefixes {
		if pfx == "" {
			return true
		}
		if strings.HasPrefix(path, pfx) {
			return true
		}
	}
	return false
}

func equalHost(want, have string, port int) bool {
	w := strings.ToLower(want)
	h := strings.ToLower(have)
	// want may be "host:port" or bare host (bare => any port).
	if i := strings.LastIndex(w, ":"); i > 0 {
		wp := w[i+1:]
		if wp == "" {
			return strings.EqualFold(h, w[:i])
		}
		return fmt.Sprintf("%s:%d", h, port) == w
	}
	return strings.EqualFold(h, w)
}

func orNoPort(port int) string {
	if port == 0 {
		return ""
	}
	return fmt.Sprintf(":%d", port)
}

func combOrAny(comb string) string {
	if comb == "" {
		return "any-host"
	}
	return comb
}

func maybePath(p string) string {
	if p == "" {
		return "/*"
	}
	return p
}

// CheckURL parses a URL and governance-checks it. Provided because agent
// code mostly thinks in URLs.
func (c *Checker) CheckURL(rawurl string, by string) (Probe, Decision) {
	var p Probe
	if u, err := url.Parse(rawurl); err == nil && u.Host != "" {
		p.Host = u.Hostname()
		if u.Port() != "" {
			fmt.Sscanf(u.Port(), "%d", &p.Port)
		} else if p.Port == 0 {
			if u.Scheme == "https" {
				p.Port = 443
			} else {
				p.Port = 80
			}
		}
		p.Path = u.Path
		if p.Path == "" {
			p.Path = "/"
		}
	}
	p.Method = ""
	p.By = by
	return p, c.Allow(p)
}
