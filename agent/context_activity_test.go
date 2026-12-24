package agent

import (
	"strings"
	"testing"
)

func TestContextActivity(t *testing.T) {
	a := contextActivity(1200, 7, 340, map[string]any{"todos": 3})
	if a.Kind != "context" {
		t.Fatalf("kind=%q", a.Kind)
	}
	for _, want := range []string{"system 1200", "工具 7", "本轮输入 340"} {
		if !strings.Contains(a.Summary, want) {
			t.Fatalf("summary missing %q: %s", want, a.Summary)
		}
	}
	md := string(a.Metadata)
	for _, want := range []string{`"system_chars":1200`, `"tools":7`, `"input_chars":340`, `"todos":3`} {
		if !strings.Contains(md, want) {
			t.Fatalf("metadata missing %q: %s", want, md)
		}
	}
}
