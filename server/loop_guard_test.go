package server

import (
	"strings"
	"testing"
)

func TestLoopGuardWarnAndHard(t *testing.T) {
	g := newLoopGuard(20, 3, 5)
	in := []byte(`{"command":"curl -s http://x/"}`)
	res := []byte("same result")

	for i := 0; i < 2; i++ {
		g.record("Bash", in, res, false)
	}
	if blocked, _ := g.check("Bash", in); blocked {
		t.Fatal("must not block before warn threshold")
	}
	g.record("Bash", in, res, false) // 3rd identical
	blocked, msg := g.check("Bash", in)
	if !blocked {
		t.Fatal("expected block at warn threshold 3")
	}
	if !strings.Contains(msg, "重复调用防护") {
		t.Fatalf("unexpected message: %s", msg)
	}
	for i := 0; i < 2; i++ {
		g.record("Bash", in, res, false) // 4th, 5th
	}
	_, msg = g.check("Bash", in)
	if !strings.Contains(msg, "硬停") {
		t.Fatalf("expected hard-stop message at 5, got: %s", msg)
	}
}

func TestLoopGuardResultChangeResets(t *testing.T) {
	g := newLoopGuard(20, 3, 5)
	in := []byte(`{"command":"curl -s http://x/"}`)
	for i := 0; i < 4; i++ {
		g.record("Bash", in, []byte("result-"+string(rune('a'+i))), false)
	}
	if blocked, _ := g.check("Bash", in); blocked {
		t.Fatal("changed results must not count as a loop")
	}
}

func TestLoopGuardArgsNormalization(t *testing.T) {
	g := newLoopGuard(20, 3, 5)
	a := []byte(`{"command":"curl -s http://x/"}`)
	b := []byte(`{  "command" : "curl -s http://x/"  }`)
	for i := 0; i < 3; i++ {
		g.record("Bash", a, []byte("same"), false)
	}
	if blocked, _ := g.check("Bash", b); !blocked {
		t.Fatal("whitespace-only difference should be the same fingerprint")
	}
	// different args must not match
	if blocked, _ := g.check("Bash", []byte(`{"command":"curl -s http://y/"}`)); blocked {
		t.Fatal("different args must not be blocked")
	}
	// different tool must not match
	if blocked, _ := g.check("Read", a); blocked {
		t.Fatal("different tool must not be blocked")
	}
}

func TestLoopGuardWindowEviction(t *testing.T) {
	g := newLoopGuard(5, 3, 5)
	in := []byte(`{"x":1}`)
	for i := 0; i < 3; i++ {
		g.record("T", in, []byte("r"), false)
	}
	if blocked, _ := g.check("T", in); !blocked {
		t.Fatal("expected block at 3")
	}
	// push 5 different calls → old entries evicted
	for i := 0; i < 5; i++ {
		g.record("T", []byte(`{"x":`+string(rune('2'+i))+`}`), []byte("r"), false)
	}
	if blocked, _ := g.check("T", in); blocked {
		t.Fatal("window eviction should clear the old count")
	}
}