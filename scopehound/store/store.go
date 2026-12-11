// Package store is the shared blackboard for SCOPEHOUND agents.
//
// Design notes (see docs/ARCHITECTURE.md §6):
//
//   - Agents READ and WRITE through the orchestrator's shared store; there is
//     no cross-agent free text. Disagreement is resolved by re-execution in
//     the Verifier lane, not by A telling B he's wrong.
//   - Facts and Assets are append-only records; Claims have a status field
//     that transitions through a fixed verification state machine.
//   - Everything here is in-memory + JSONL snapshot (for the demo and the
//     single-container Render production path). For a multi-node deployment
//     you swap the persistence backend — the in-memory core is unchanged.
package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// Role identifies which agent (or operator) owned a blackboard record.
type Role string

const (
	RoleRecon        Role = "recon"
	RoleTester       Role = "tester"
	RoleVerifier     Role = "verifier"
	RoleReporter     Role = "reporter"
	RoleOrchestrator Role = "orchestrator"
	RoleOperator     Role = "operator"
	RoleCalibrator   Role = "calibrator"
)

// ClaimStatus is the ONLY place a verification state may live. See ARCHITECTURE §3.
type ClaimStatus string

const (
	StatusUninvestigated ClaimStatus = "Unverified"
	StatusInvestigating  ClaimStatus = "Under Investigation"
	StatusValidated      ClaimStatus = "Validated"
	StatusFalsePositive  ClaimStatus = "False Positive"
	StatusRequiresManual ClaimStatus = "Requires Manual Review"
)

// AllowedClaimTransitions encodes the §3 state machine. Any state transition
// not present in this map is rejected by the store — the store is the only
// writer to a claim's Status, and only valid transitions are accepted.
var AllowedClaimTransitions = map[ClaimStatus]map[ClaimStatus]bool{
	StatusUninvestigated: {StatusInvestigating: true, StatusRequiresManual: true},
	StatusInvestigating: {
		StatusInvestigating: true, StatusValidated: true,
		StatusFalsePositive: true, StatusRequiresManual: true,
	},
	StatusValidated:     {},                          // terminal
	StatusFalsePositive: {StatusInvestigating: true}, // re-verify allowed
	StatusRequiresManual: {
		StatusInvestigating: true, StatusValidated: true,
		StatusFalsePositive: true,
	},
}

// ReproKind identifies a single step inside a claim's reproduction recipe.
type ReproKind string

const (
	ReproHTTP  ReproKind = "http"
	ReproShell ReproKind = "shell"
	ReproFile  ReproKind = "file"
)

// ReproStep is one atomic reproduction step. It is *self-contained*: it can
// be re-executed later by the Verifier without any other context.
type ReproStep struct {
	Kind     ReproKind         `json:"kind"`
	Method   string            `json:"method,omitempty"` // http
	Path     string            `json:"path,omitempty"`   // http
	Host     string            `json:"host,omitempty"`   // http (target host)
	Port     int               `json:"port,omitempty"`   // http
	Headers  map[string]string `json:"headers,omitempty"`
	Body     string            `json:"body,omitempty"`     // http
	Cmd      string            `json:"cmd,omitempty"`      // shell
	FilePath string            `json:"filepath,omitempty"` // file
	Expected string            `json:"expected,omitempty"` // observable predicate (a sentence)
	Observed string            `json:"observed,omitempty"` // filled by the executor
	OK       *bool             `json:"ok,omitempty"`       // filled by the executor
}

// StepResult mirrors ReproStep but only the fields the executor fills in.
type StepResult struct {
	Index    int    `json:"index"`
	Observed string `json:"observed"`
	OK       bool   `json:"ok"`
	Err      string `json:"err,omitempty"`
}

// Control is an (independent) executor result for one of the two controls.
type Control struct {
	Name  string       `json:"name"` // "negative" or "positive"
	OK    bool         `json:"ok"`   // true = the control behaved as expected
	Steps []StepResult `json:"steps,omitempty"`
	Note  string       `json:"note,omitempty"`
}

// Claim is a structured finding. It is append-only to the blackboard except
// for one field: Status, which the store enforces transitions on.
type Claim struct {
	ID         string              `json:"id"`
	Text       string              `json:"text"`               // one-line hypothesis
	Category   string              `json:"category"`           // vuln class, free-form
	Surface    string              `json:"surface"`            // in-scope asset ref (host:port path)
	Severity   string              `json:"severity"`           // critical|high|medium|low|info
	Repro      []ReproStep         `json:"repro"`              // ordered reproduction recipe
	Controls   map[string]*Control `json:"controls,omitempty"` // "negative" / "positive"
	Status     ClaimStatus         `json:"status"`
	CreatedAt  time.Time           `json:"created_at"`
	UpdatedAt  time.Time           `json:"updated_at"`
	By         Role                `json:"by"`
	VerifyNote string              `json:"verify_note,omitempty"` // set by the Verifier lane
}

// Asset is something the Recon agent discovered that is in-scope. It's an
// observable (host/port/path) + metadata the tester lane can pick up.
type Asset struct {
	ID           string         `json:"id"`
	Host         string         `json:"host"`
	Port         int            `json:"port"`
	Path         string         `json:"path"`
	Kind         string         `json:"kind"` // "endpoint" | "resource" | "page" | "file"
	Meta         map[string]any `json:"meta,omitempty"`
	Source       Role           `json:"source"`
	DiscoveredAt time.Time      `json:"discovered_at"`
}

// Fact is a free-form-but-structured blackboard record. Agents use Facts for
// everything that is NOT a claim or an asset (planner rationale, calibrator
// scores, governance notes, etc.).
type Fact struct {
	ID        string         `json:"id"`
	Subject   string         `json:"subject"`
	Actor     Role           `json:"actor"`
	Content   string         `json:"content"`
	Meta      map[string]any `json:"meta,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
}

// Manifest is the signed, hash-chained scope manifest the Recon agent emits.
// It is the trust root for the governance layer (§4).
type Manifest struct {
	ID         string      `json:"id"`
	TTL        time.Time   `json:"ttl"`
	Hosts      []string    `json:"hosts"` // host:port strings
	Paths      []string    `json:"paths"` // allowed path prefixes
	Exclusions []Exclusion `json:"exclusions"`
	AllowRules []AllowRule `json:"allow_rules"`
	Sig        string      `json:"sig"` // hash chain for this manifest
	PrevSig    string      `json:"prev_sig,omitempty"`
	CreatedBy  Role        `json:"created_by"`
	CreatedAt  time.Time   `json:"created_at"`
}

type AllowRule struct {
	Host    string   `json:"host,omitempty"`
	Path    string   `json:"path,omitempty"`
	Methods []string `json:"methods,omitempty"`
	Note    string   `json:"note,omitempty"`
}

type Exclusion struct {
	Host   string `json:"host,omitempty"`
	Path   string `json:"path,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// Store is the in-memory blackboard. All reads and writes go through
// method-locks on this struct — so individual agent goroutines can share a
// single store safely.
type Store struct {
	mu           sync.RWMutex
	manifests    map[string]*Manifest
	manifestHead string // latest manifest ID
	assets       map[string]*Asset
	facts        []Fact
	claims       map[string]*Claim
	claimOrder   []string

	seq     atomic.Int64
	factSeq atomic.Int64
}

func New() *Store {
	return &Store{
		manifests: map[string]*Manifest{},
		assets:    map[string]*Asset{},
		claims:    map[string]*Claim{},
	}
}

// NextStep is a stable but not-secret internal ID.
func (s *Store) nextID(prefix string) string {
	n := s.seq.Add(1)
	return fmt.Sprintf("%s-%d", prefix, n)
}

var _ = sha256.New // imported for ClaimHash; keep alive
var _ = hex.EncodeToString

// ---- manifests ----

func (s *Store) PublishManifest(m Manifest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m.ID == "" {
		m.ID = s.nextID("man")
	}
	if m.CreatedAt.IsZero() {
		m.CreatedAt = time.Now()
	}
	if m.Sig == "" {
		m.Sig = manifestSig(m, s.manifestHead)
	}
	m.PrevSig = s.manifestHead
	s.manifests[m.ID] = &m
	s.manifestHead = m.ID
	return nil
}

func (s *Store) LatestManifest() (*Manifest, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.manifestHead == "" {
		return nil, false
	}
	m, ok := s.manifests[s.manifestHead]
	return m, ok
}

func manifestSig(m Manifest, prev string) string {
	type norm struct {
		ID         string      `json:"id"`
		Hosts      []string    `json:"hosts"`
		Paths      []string    `json:"paths"`
		Exclusions []Exclusion `json:"exclusions"`
		AllowRules []AllowRule `json:"allow_rules"`
		PrevSig    string      `json:"prev_sig"`
	}
	b, _ := json.Marshal(norm{ID: m.ID, Hosts: m.Hosts, Paths: m.Paths, Exclusions: m.Exclusions, AllowRules: m.AllowRules, PrevSig: prev})
	su := sha256.Sum256(b)
	return hex.EncodeToString(su[:])
}

// ---- assets ----

func (s *Store) AddAsset(a Asset) (*Asset, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a.ID == "" {
		a.ID = s.nextID("as")
	}
	if a.DiscoveredAt.IsZero() {
		a.DiscoveredAt = time.Now()
	}
	// Deterministic ID for a given host:port:path so re-discovery is idempotent.
	a.ID = "as-" + hostAssetKey(a.Host, a.Port, a.Path)
	if _, exists := s.assets[a.ID]; exists {
		return s.assets[a.ID], nil
	}
	s.assets[a.ID] = &a
	return &a, nil
}

func hostAssetKey(host string, port int, path string) string {
	b, _ := json.Marshal([]any{host, port, path})
	su := sha256.Sum256(b)
	return hex.EncodeToString(su[:8])
}

func (s *Store) Assets() []Asset {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Asset, 0, len(s.assets))
	for _, a := range s.assets {
		out = append(out, *a)
	}
	return out
}

// ---- facts ----

func (s *Store) AddFact(subject string, actor Role, content string, meta map[string]any) (*Fact, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := Fact{
		ID:        fmt.Sprintf("fact-%d", s.factSeq.Add(1)),
		Subject:   subject,
		Actor:     actor,
		Content:   content,
		Meta:      meta,
		CreatedAt: time.Now(),
	}
	s.facts = append(s.facts, f)
	return &f, nil
}

// RecentFacts is the tail of the fact stream (newest last), capped.
func (s *Store) RecentFacts(limit int) []Fact {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 || limit > len(s.facts) {
		limit = len(s.facts)
	}
	if limit == 0 {
		return []Fact{}
	}
	start := len(s.facts) - limit
	return append([]Fact{}, s.facts[start:]...)
}

// AssetCount is a cheap counter for the dashboard.
func (s *Store) AssetCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.assets)
}

// ---- claims ----

// NewClaim returns a claim with Status = Uninvestigated.
func (s *Store) NewClaim(c Claim) (*Claim, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.ID == "" {
		c.ID = s.nextID("c")
	}
	if c.Status == "" {
		c.Status = StatusUninvestigated
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now()
	}
	c.UpdatedAt = c.CreatedAt
	if c.Controls == nil {
		c.Controls = map[string]*Control{}
	}
	s.claims[c.ID] = &c
	s.claimOrder = append(s.claimOrder, c.ID)
	return &c, nil
}

// SetClaimStatus transitions one claim to the given status, enforcing the
// §3 state machine. Returns an error if the transition is not allowed.
func (s *Store) SetClaimStatus(id string, to ClaimStatus) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.claims[id]
	if !ok {
		return fmt.Errorf("store: no claim %q", id)
	}
	if c.Status == to {
		return nil
	}
	if !AllowedClaimTransitions[c.Status][to] {
		return fmt.Errorf("store: illegal transition %s -> %s for claim %s", c.Status, to, id)
	}
	c.Status = to
	c.UpdatedAt = time.Now()
	return nil
}

func (s *Store) SetClaimVerifyNote(id, note string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.claims[id]
	if !ok {
		return fmt.Errorf("store: no claim %q", id)
	}
	c.VerifyNote = note
	c.UpdatedAt = time.Now()
	return nil
}

func (s *Store) SetClaimControl(id, name string, ctrl *Control) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.claims[id]
	if !ok {
		return fmt.Errorf("store: no claim %q", id)
	}
	if c.Controls == nil {
		c.Controls = map[string]*Control{}
	}
	c.Controls[name] = ctrl
	c.UpdatedAt = time.Now()
	return nil
}

func (s *Store) Claims() []Claim {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Claim, 0, len(s.claimOrder))
	for _, id := range s.claimOrder {
		out = append(out, *s.claims[id])
	}
	return out
}

func (s *Store) Claim(id string) (*Claim, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.claims[id]
	if !ok {
		return nil, false
	}
	cp := *c
	return &cp, true
}

// ClaimCount is a cheap counter for the dashboard.
func (s *Store) ClaimCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.claimOrder)
}

// Summary gives the dashboard a one-line tally.
func (s *Store) Summary() map[ClaimStatus]int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := map[ClaimStatus]int{}
	for _, c := range s.claims {
		out[c.Status]++
	}
	return out
}

// Close is a no-op reserved for a future persistence backend swap.
func (s *Store) Close() error { return nil }
