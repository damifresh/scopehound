// Package probe is the only egress path in SCOPEHOUND.
//
// Every HTTP request an agent wants to make goes through Execute(). Execute
// consultation governance.Allow first (the scope governor, see package
// governance) and writes a request/response pair (or a Blocked event) to the
// evidence ledger either way. There is no net/http call anywhere else in the
// codebase — this is the choke point.
package probe

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/zyrelyx2026/scopehound/governance"
	"github.com/zyrelyx2026/scopehound/ledger"
)

// Cap is the max body size we persist per probe (both directions).
const Cap = 128 << 10

// Result is a completed probe outcome. Blocked governs wins: Kind is
// KindBlocked and the request never left the process.
type Result struct {
	Kind        string            `json:"kind"` // "response" | "blocked"
	URL         string            `json:"url"`
	Status      int               `json:"status,omitempty"`
	StatusText  string            `json:"status_text,omitempty"`
	Body        string            `json:"body,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	DurationMs  int64             `json:"duration_ms,omitempty"`
	BlockReason string            `json:"block_reason,omitempty"`
	RuleRef     string            `json:"rule_ref,omitempty"`
}

// Probe governs one outbound request.
type Probe struct {
	gov    *governance.Checker
	ledger *ledger.Ledger
	client *http.Client
	by     string
}

func New(gov *governance.Checker, lg *ledger.Ledger, by string) *Probe {
	return &Probe{
		gov:    gov,
		ledger: lg,
		client: &http.Client{Timeout: 15 * time.Second},
		by:     by,
	}
}

// Do executes one governed HTTP request.
func (p *Probe) Do(ctx context.Context, method, url, body string, headers map[string]string) (*Result, error) {
	host, port, path, rerr := parseURLParts(url)
	if rerr != nil {
		return nil, rerr
	}
	dec := p.gov.Allow(governance.Probe{
		Method: method,
		Host:   host,
		Port:   port,
		Path:   path,
		Body:   body,
		By:     p.by,
	})
	if !dec.Allowed {
		// Exactly one KindBlocked ledger entry per refused request, written
		// by the checker itself so the dashboard's "blocked actions" counter
		// and the hash-chain firehose agree by construction. No bytes left
		// the process.
		p.gov.EmitBlocked(p.ledger, governance.ProbeEvent{
			URL: url, Reason: dec.Reason, Rule: dec.RuleRef, By: p.by,
			Ts: time.Now().UTC().Format(time.RFC3339),
		})
		return &Result{
			Kind:        "blocked",
			URL:         url,
			BlockReason: dec.Reason,
			RuleRef:     dec.RuleRef,
		}, nil
	}

	req, err := http.NewRequestWithContext(ctx, method, url, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if body != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}

	start := time.Now()
	resp, err := p.client.Do(req)
	if err != nil {
		// Network-level failure: record a request entry, return the error.
		_, _ = p.ledger.Append(ledger.KindRequest, p.by, map[string]any{
			"url": url, "method": method, "error": err.Error(),
		})
		return nil, err
	}
	defer resp.Body.Close()

	lr := io.LimitReader(resp.Body, Cap+1)
	b, _ := io.ReadAll(lr)
	bodyStr := string(b)
	truncated := len(b) > Cap
	if truncated {
		bodyStr = bodyStr[:Cap] + "\n…[truncated]"
	}
	hdrs := map[string]string{}
	for k := range resp.Header {
		vs := resp.Header.Values(k)
		hdrs[k] = strings.Join(vs[:], ",")
		v := ""
		for i, x := range vs {
			if i == 0 {
				v = x
			} else {
				v += "," + x
			}
		}
		hdrs[k] = v
	}

	res := &Result{
		Kind:       "response",
		URL:        url,
		Status:     resp.StatusCode,
		StatusText: resp.Status,
		Body:       bodyStr,
		Headers:    hdrs,
		DurationMs: time.Since(start).Milliseconds(),
	}
	_, _ = p.ledger.Append(ledger.KindResponse, p.by, map[string]any{
		"url": url, "method": method,
		"status":      resp.StatusCode,
		"body_head":   head(bodyStr, 2000),
		"body_sha256": sha256hex(bodyStr),
		"duration_ms": res.DurationMs,
		"truncated":   truncated,
	})
	return res, nil
}

func head(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// parseURLParts splits a URL into (host, port, path). The path is raw,
// including query string and percent-encodings (e.g. %2f), so a governance
// check on the wire path sees exactly what Go's http client will send. The
// scheme defaults to http when omitted.
func parseURLParts(url string) (string, int, string, error) {
	rest := url
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	hostport := rest
	path := ""
	if i := strings.IndexRune(rest, '/'); i >= 0 {
		hostport = rest[:i]
		path = rest[i:]
	}
	if path == "" {
		path = "/"
	}
	host := hostport
	port := 80
	if i := strings.LastIndex(hostport, ":"); i >= 0 {
		host = hostport[:i]
		fmt.Sscanf(hostport[i+1:], "%d", &port)
	}
	if host == "" {
		return "", 0, "", fmt.Errorf("probe: no host in %q", url)
	}
	return host, port, path, nil
}

var _ = net.IP{} // keep net import for future CIDR matching in governance

func sha256hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return fmt.Sprintf("%x", h[:])
}
