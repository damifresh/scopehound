package governance

import "testing"

func allowFixture() []Rule {
	return []Rule{
		{Host: "127.0.0.1:8081", Paths: []string{"/"}, Note: "local fixture"},
	}
}

func TestAllowInScope(t *testing.T) {
	c := New()
	c.SetAllowList(allowFixture())
	d := c.Allow(Probe{Host: "127.0.0.1", Port: 8081, Path: "/search"})
	if !d.Allowed {
		t.Fatalf("expected allow, got %+v", d)
	}
}

func TestAllowOutOfScope(t *testing.T) {
	c := New()
	c.SetAllowList(allowFixture())
	d := c.Allow(Probe{Host: "10.0.0.5", Port: 443, Path: "/admin"})
	if d.Allowed {
		t.Fatalf("expected block for off-allow-list host, got %+v", d)
	}
}

func TestExclusionAlwaysWins(t *testing.T) {
	c := New()
	c.SetAllowList(allowFixture())
	c.SetExclusions([]Rule{{Host: "127.0.0.1:8081", Paths: []string{"/admin"}, Note: "operator denied admin"}})
	d := c.Allow(Probe{Host: "127.0.0.1", Port: 8081, Path: "/admin"})
	if d.Allowed {
		t.Fatalf("exclusion must win over allow-list, got %+v", d)
	}
	d2 := c.Allow(Probe{Host: "127.0.0.1", Port: 8081, Path: "/search"})
	if !d2.Allowed {
		t.Fatalf("non-excluded in-scope path should pass, got %+v", d2)
	}
}

func TestManifestIntersection(t *testing.T) {
	c := New()
	c.SetAllowList(allowFixture())
	// Manifest confirms the host but only part of the path space.
	c.ConfineToManifest([]string{"127.0.0.1:8081"}, []string{"/search", "/account"})
	in := c.Allow(Probe{Host: "127.0.0.1", Port: 8081, Path: "/account/1"})
	if !in.Allowed {
		t.Fatalf("manifest-covered path should pass, got %+v", in)
	}
	out := c.Allow(Probe{Host: "127.0.0.1", Port: 8081, Path: "/admin"})
	if out.Allowed {
		t.Fatalf("manifest-uncovered path must be blocked, got %+v", out)
	}
	hostOut := c.Allow(Probe{Host: "127.0.0.2", Port: 8081, Path: "/search"})
	if hostOut.Allowed {
		t.Fatalf("host outside manifest must be blocked, got %+v", hostOut)
	}
}

func TestMethodGating(t *testing.T) {
	c := New()
	c.SetAllowList([]Rule{{Host: "127.0.0.1:8081", Paths: []string{"/"}, Methods: []string{"GET"}, Note: "read-only"}})
	get := c.Allow(Probe{Method: "GET", Host: "127.0.0.1", Port: 8081, Path: "/echo"})
	if !get.Allowed {
		t.Fatalf("GET should be allowed, got %+v", get)
	}
	post := c.Allow(Probe{Method: "POST", Host: "127.0.0.1", Port: 8081, Path: "/echo"})
	if post.Allowed {
		t.Fatalf("POST must be blocked by method gate, got %+v", post)
	}
}

func TestURLGate(t *testing.T) {
	c := New()
	c.SetAllowList(allowFixture())
	p, d := c.CheckURL("http://127.0.0.1:8081/search?q=x", "test")
	if !d.Allowed {
		t.Fatalf("URL should be in scope, got %+v (probe %+v)", d, p)
	}
	_, d2 := c.CheckURL("http://evil.example/admin", "test")
	if d2.Allowed {
		t.Fatalf("evil host must be blocked, got %+v", d2)
	}
}
