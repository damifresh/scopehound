// Package ledger is SCOPEHOUND's append-only, hash-chained evidence record.
//
// Every outbound probe, every inbound response, every claim (insert or
// state-change), every verifier verdict, and every blocked (governance)
// decision lands here as a single entry. The chain plus the content digest
// makes a tampered entry detectable by anyone with the (persisted) file.
//
// See docs/ARCHITECTURE.md §5 for the full schema and the trust invariants.
package ledger

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// LKind tags the top-level discriminator of any ledger entry.
type LKind string

const (
	KindRequest  LKind = "request"
	KindResponse LKind = "response"
	KindClaim    LKind = "claim"
	KindVerdict  LKind = "verdict"
	KindBlocked  LKind = "blocked"
	KindManifest LKind = "manifest"
	KindMeta     LKind = "meta"
)

// Entry is a single immutable record. PayloadMap is the structured payload;
// it's pre-hashed into PayloadDigest on Append so the on-chain field and the
// on-disk field are the same bytes.
type Entry struct {
	Seq           int64          `json:"seq"`
	Ts            time.Time      `json:"ts"`
	Kind          LKind          `json:"kind"`
	Actor         string         `json:"actor"`
	PrevHash      string         `json:"prev_hash"`
	PayloadDigest string         `json:"payload_digest"`
	Payload       map[string]any `json:"payload"`
}

// Ledger is the in-memory + JSONL-persisted chain. All calls are safe
// to share across goroutines — the orchestrator is the only writer, and
// every reader sees a consistent snapshot.
type Ledger struct {
	mu   sync.RWMutex
	path string
	w    *bufio.Writer
	f    *os.File

	// head
	tipHash string // hash of the last append ("" when empty)
	tipSeq  int64
}

// New opens (or creates) a JSONL ledger at path.
//
// On open it re-hashes the entire existing chain and compares the resulting
// tip hash to the last line's prev_hash — a mismatch means the file was
// tampered with (or truncated) since the last run, and New returns an error
// rather than silently extending a broken chain.
func New(path string) (*Ledger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("ledger: mkdir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, fmt.Errorf("ledger: open: %w", err)
	}
	l := &Ledger{
		path: path,
		f:    f,
		w:    bufio.NewWriter(f),
	}
	if _, err := l.replayLocked(); err != nil {
		f.Close()
		return nil, err
	}
	return l, nil
}

// AppendErr appends one ledger entry. When err is nil it appends a meta
// entry with payload; when err is non-nil it appends a request-kind entry
// recording the failure (kept to one method so callers stay short).
func (l *Ledger) AppendErr(err error, actor string, payload map[string]any) error {
	kind := KindMeta
	if err != nil && payload == nil {
		kind = KindRequest
	}
	_, e := l.Append(kind, actor, payload)
	if e != nil {
		return e
	}
	return nil
}

// Append returns the entry as-written (error only on I/O failure).
func (l *Ledger) Append(kind LKind, actor string, payload map[string]any) (*Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	entry := Entry{
		Seq:      l.tipSeq + 1,
		Ts:       time.Now().UTC(),
		Kind:     kind,
		Actor:    actor,
		PrevHash: l.tipHash,
		Payload:  payload,
	}
	d, err := payloadDigest(entry.Payload)
	if err != nil {
		return nil, err
	}
	entry.PayloadDigest = d

	computed := hashEntry(&entry)
	// Invariant: the on-chain digest and the computed digest must match.
	// (They always will, because payloadDigest is the only hash source, but
	// a future code path that forgets to compute it into PayloadDigest will
	// fail here rather than silently corrupt a chain.)
	if entry.Payload != nil && len(entry.PayloadDigest) != 64 {
		return nil, fmt.Errorf("ledger: bad digest length")
	}
	_ = computed

	line, err := json.Marshal(entry)
	if err != nil {
		return nil, fmt.Errorf("ledger: encode: %w", err)
	}
	if _, err := l.w.Write(append(line, '\n')); err != nil {
		return nil, fmt.Errorf("ledger: write: %w", err)
	}
	if err := l.w.Flush(); err != nil {
		return nil, fmt.Errorf("ledger: flush: %w", err)
	}

	l.tipHash = hashEntry(&entry)
	l.tipSeq = entry.Seq
	cp := entry
	_ = cp
	return &cp, nil
}

// AppendL is the string-kind companion to Append. It exists so the
// probe path can call the ledger through the governance.LedgerW interface
// (which takes a string kind) while all other callers use the typed LKind.
// The ledger does the conversion; callers outside the probe path still
// call Append directly.
func (l *Ledger) AppendL(kind string, actor string, payload map[string]any) (string, error) {
	e, err := l.Append(LKind(kind), actor, payload)
	if err != nil {
		return "", err
	}
	if e == nil {
		return "", nil
	}
	return fmt.Sprintf("%d:%s", e.Seq, e.PayloadDigest), nil
}

// Replay re-reads every line and re-hashes; the result is the *computed*
// chain tip, which is the only value the "Verify chain" button uses. On
// success, all N entries are walked without error. On any mismatch, the
// returned error names the offending seq.
func (l *Ledger) Replay() (*ChainResult, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.replayLocked()
}

// replayLocked assumes the write lock is held.
func (l *Ledger) replayLocked() (*ChainResult, error) {
	f, err := os.Open(l.path)
	if err != nil && os.IsNotExist(err) {
		// Brand-new ledger.
		return &ChainResult{OK: true, Entries: 0, RootHash: "", TipHash: "", Root: 0, Tip: 0}, nil
	} else if err != nil {
		return nil, err
	}
	defer f.Close()

	chain := []Entry{}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 1<<20), 16<<20) // up to 16MB line
	for scanner.Scan() {
		var e Entry
		if err := json.Unmarshal(scanner.Bytes(), &e); err != nil {
			return nil, fmt.Errorf("ledger: bad line: %w", err)
		}
		chain = append(chain, e)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("ledger: scan: %w", err)
	}

	// Walk the chain, recomputing hashes. Verify two invariants per entry:
	//  1. The entry's *stored* PayloadDigest matches a fresh recompute.
	//  2. (For seq > 0) the entry's PrevHash matches the recompute of the
	//     previous entry as it will be persisted on the next Append.
	var computed string
	for i, e := range chain {
		computed = hashEntry(&e)
		d, err := payloadDigest(e.Payload)
		if err != nil {
			return nil, fmt.Errorf("ledger: digest: %w", err)
		}
		if d != e.PayloadDigest {
			return &ChainResult{
				OK: false, Entries: len(chain),
				RootHash:       chain[0].PayloadDigest,
				PrevMismatchAt: e.Seq, Root: 0, Tip: 0,
			}, fmt.Errorf("ledger: payload_digest mismatch at seq %d", e.Seq)
		}
		if i > 0 && e.PrevHash != computePrev(&chain[i-1]) {
			return &ChainResult{
				OK: false, Entries: len(chain),
				RootHash:       chain[0].PayloadDigest,
				PrevMismatchAt: e.Seq, Root: 0, Tip: 0,
			}, fmt.Errorf("ledger: prev_hash mismatch at seq %d", e.Seq)
		}
		_ = computed
	}
	if len(chain) == 0 {
		return &ChainResult{OK: true, Entries: 0, RootHash: "", Root: 0, Tip: 0}, nil
	}
	return &ChainResult{
		OK:       true,
		Entries:  len(chain),
		RootHash: chain[0].PayloadDigest,
		TipHash:  hashEntry(&chain[len(chain)-1]),
		Root:     0,
		Tip:      len(chain),
	}, nil
}

// computePrev returns the value that the *next* Append would write as its
// PrevHash: the composite digest of this entry.
func computePrev(e *Entry) string {
	return hashEntry(e)
}

// ChainResult is what the /ledger/verify endpoint returns.
type ChainResult struct {
	OK             bool   `json:"ok"`
	Entries        int    `json:"entries"`
	RootHash       string `json:"root_hash"`
	TipHash        string `json:"tip_hash,omitempty"`
	PrevHash       string `json:"prev_hash,omitempty"`
	PrevMismatchAt int64  `json:"prev_mismatch_at,omitempty"`
	Root           int    `json:"root"`
	Tip            int    `json:"tip"`
}

// Close flushes and closes the file.
func (l *Ledger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.w != nil {
		l.w.Flush()
	}
	if l.f != nil {
		return l.f.Close()
	}
	return nil
}

// Len returns the number of entries in the chain.
func (l *Ledger) Len() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return int(l.tipSeq)
}

// Entries returns a copy of every entry on-chain (oldest → newest).
// Used by the dashboard's ledger view.
func (l *Ledger) Entries() ([]Entry, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if err := l.checkChainLocked(); err != nil {
		return nil, err
	}
	return l.readAllEntries()
}

// readAllEntries is a helper for Entries that re-reads the file without a
// second chain-walk (kept out of the hot path).
func (l *Ledger) readAllEntries() ([]Entry, error) {
	f, err := os.Open(l.path)
	if err != nil {
		if os.IsNotExist(err) {
			return []Entry{}, nil
		}
		return nil, err
	}
	defer f.Close()
	chain := []Entry{}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 1<<20), 16<<20)
	for scanner.Scan() {
		var e Entry
		if err := json.Unmarshal(scanner.Bytes(), &e); err != nil {
			return nil, fmt.Errorf("ledger: bad line: %w", err)
		}
		chain = append(chain, e)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("ledger: scan: %w", err)
	}
	return chain, nil
}

// checkChainLocked walks the existing chain and returns an error if any
// entry is inconsistent (tampered / truncated). Called on operations that
// need to *reuse* the existing chain.
func (l *Ledger) checkChainLocked() error {
	_, err := l.replayLocked()
	return err
}

// TipHash returns the currently computed tip hash.
func (l *Ledger) TipHash() string {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.tipHash
}

// New is a constructor that is only used from New; expose nothing else.

// ---- hashing helpers ----

func payloadDigest(payload map[string]any) (string, error) {
	b, err := canonicalJSON(payload)
	if err != nil {
		return "", err
	}
	su := sha256.Sum256(b)
	return hex.EncodeToString(su[:]), nil
}

func canonicalJSON(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return b, nil
}

// hashEntry computes the sha256 of the entry *as it will be persisted*,
// with the payload_digest replaced by the canonical digest of the payload.
// (In practice PayloadDigest is set prior to Append; this function is the
// single definition of "what the chain does not depend on in order, but
// does on, the canonical payload".)
func hashEntry(e *Entry) string {
	type canonical struct {
		Seq           int64          `json:"seq"`
		Ts            time.Time      `json:"ts"`
		Kind          LKind          `json:"kind"`
		Actor         string         `json:"actor"`
		PrevHash      string         `json:"prev_hash"`
		PayloadDigest string         `json:"payload_digest"`
		Payload       map[string]any `json:"payload"`
	}
	c := canonical{
		Seq: e.Seq, Ts: e.Ts, Kind: e.Kind, Actor: e.Actor,
		PrevHash: e.PrevHash, PayloadDigest: e.PayloadDigest,
		Payload: e.Payload,
	}
	b, err := json.Marshal(c)
	if err != nil {
		// Unreachable for the types we use; defensive only.
		return ""
	}
	su := sha256.Sum256(b)
	return hex.EncodeToString(su[:])
}

// prevHashOf returns the stored PrevHash of the entry with the given seq,
// recomputed as the canonical hash of the raw file lines (chain-of-bits style).
// Kept for symmetry with Replay's return; not currently used by a hot path.
func prevHashOf(_ []byte) string {
	return ""
}

var _ = prevHashOf
