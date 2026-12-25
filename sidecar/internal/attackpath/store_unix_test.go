//go:build !windows

package attackpath

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenCanonicalizesSymlinkedDataDirAndRejectsQuestionMark(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(base, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	store, err := Open(context.Background(), linkDir)
	if err != nil {
		t.Fatalf("Open via symlinked dir failed: %v", err)
	}
	_ = store.Close()

	badDir := filepath.Join(base, "has?mark")
	if _, err := Open(context.Background(), badDir); err == nil || !strings.Contains(err.Error(), "cannot contain '?'") {
		t.Fatalf("Open with '?' dir = %v, want '?' rejection", err)
	}
}

func TestCanonicalDatabasePathResolvesSymlinkedDataDir(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(base, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(realDir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := CanonicalDatabasePath(linkDir)
	if err != nil {
		t.Fatalf("CanonicalDatabasePath via symlinked dir failed: %v", err)
	}
	if want := DatabasePath(resolved); got != want {
		t.Fatalf("CanonicalDatabasePath(symlinked dir) = %q, want %q", got, want)
	}
}
