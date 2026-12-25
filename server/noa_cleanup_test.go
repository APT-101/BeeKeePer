package server

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCleanupNoaRoot(t *testing.T) {
	root := t.TempDir()
	oldDir := filepath.Join(root, "old-session")
	freshDir := filepath.Join(root, "fresh-session")
	if err := os.MkdirAll(filepath.Join(oldDir, "tier1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(freshDir, "tier1"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldFile := filepath.Join(oldDir, "tier1", "b1.md")
	freshFile := filepath.Join(freshDir, "tier1", "b1.md")
	if err := os.WriteFile(oldFile, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(freshFile, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-40 * 24 * time.Hour)
	_ = os.Chtimes(oldFile, oldTime, oldTime)
	_ = os.Chtimes(filepath.Join(oldDir, "tier1"), oldTime, oldTime)
	_ = os.Chtimes(oldDir, oldTime, oldTime)

	n := cleanupNoaRoot(root, 30*24*time.Hour, time.Now())
	if n != 1 {
		t.Fatalf("removed=%d want 1", n)
	}
	if _, err := os.Stat(oldDir); !os.IsNotExist(err) {
		t.Fatal("old session dir was not removed")
	}
	if _, err := os.Stat(freshDir); err != nil {
		t.Fatal("fresh session dir must be kept")
	}
}
