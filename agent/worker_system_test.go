package agent

import (
	"strings"
	"testing"
)

func TestBuildWorkerSystem_StaticPrefixCacheable(t *testing.T) {
	static := "STATIC SYSTEM"
	sys, boundary := buildWorkerSystem(static, "INTENT A", DeferredInfo{})
	if len(sys) != 2 || sys[0] != static || sys[1] != "INTENT A" {
		t.Fatalf("unexpected system: %v", sys)
	}
	if boundary != 1 {
		t.Fatalf("boundary=%d want 1 (static prefix only)", boundary)
	}
	if strings.Join(sys[:boundary], "") != static {
		t.Fatalf("cached prefix must be the static part only: %v", sys[:boundary])
	}

	// different intent → same cached prefix
	sys2, boundary2 := buildWorkerSystem(static, "INTENT B", DeferredInfo{})
	if boundary2 != boundary || strings.Join(sys2[:boundary2], "") != strings.Join(sys[:boundary], "") {
		t.Fatalf("static prefix changed across intents")
	}
}

func TestBuildWorkerSystem_WithDeferredBlock(t *testing.T) {
	def := DeferredInfo{
		Deferred:    []string{"mcp__browser__navigate"},
		GlobalNames: []string{"mcp__browser__navigate"},
	}
	sys, boundary := buildWorkerSystem("STATIC", "DYN", def)
	if len(sys) != 3 {
		t.Fatalf("expected [static, deferred-block, dyn], got %d segments", len(sys))
	}
	if boundary != 2 {
		t.Fatalf("boundary=%d want 2 (static + deferred block)", boundary)
	}
	if !strings.Contains(sys[1], "mcp__browser__navigate") {
		t.Fatalf("deferred block missing tool: %s", sys[1])
	}
	if sys[2] != "DYN" {
		t.Fatalf("dynamic segment misplaced: %q", sys[2])
	}
}

func TestBuildWorkerSystem_EmptyDynamic(t *testing.T) {
	sys, boundary := buildWorkerSystem("STATIC", "   ", DeferredInfo{})
	if len(sys) != 1 || boundary != 1 {
		t.Fatalf("expected single static segment + boundary 1, got %v,%d", sys, boundary)
	}
}
