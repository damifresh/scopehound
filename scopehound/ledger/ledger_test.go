package ledger

import (
	"os"
	"strings"
	"testing"
)

// TestAppendReplayRoundTrip: append 3 entries, reopen, verify the chain walks
// cleanly, then tamper and confirm the chain fails.
func TestAppendReplayRoundTrip(t *testing.T) {
	path := t.TempDir() + "/chain.jsonl"

	l, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := l.Append(KindMeta, "test", map[string]any{"i": i}); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	l.Close()

	l2, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	res, err := l2.Replay()
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if !res.OK || res.Entries != 3 {
		t.Fatalf("bad chain result: %+v", res)
	}

	// Tamper: flip the value inside the payload object of the first entry and
	// confirm the chain now reports ok=false (PayloadDigest mismatch at seq 0,
	// and Cascading prev_hash mismatch at seq 1).
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	tampered := tamperFirstJSONPayload(lines[0])
	if tampered == lines[0] {
		t.Fatal("tamper did not change the line")
	}
	lines[0] = tampered
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	// A tampered chain must be rejected — either at open (New re-hashes and
	// refuses to extend a broken chain) or at Replay.
	l3, err := New(path)
	if err != nil {
		return // open rejected the tampered chain: correct behavior
	}
	defer l3.Close()
	res3, err := l3.Replay()
	if err == nil && res3.OK {
		t.Fatalf("tampered chain still verifies: %+v", res3)
	}
}

// tamperFirstJSONPayload flips the value inside the entry's flat
// "payload":{"i":N} object (leaving the outer shape intact).
func tamperFirstJSONPayload(line string) string {
	const key = `"i":`
	idx := strings.Index(line, key)
	if idx < 0 {
		return line
	}
	d := line[idx+len(key)]
	if d < '0' || d > '9' {
		return line
	}
	nb := []byte(line)
	if nb[idx+len(key)] == '1' {
		nb[idx+len(key)] = '2'
	} else {
		nb[idx+len(key)] = '1'
	}
	return string(nb)
}
