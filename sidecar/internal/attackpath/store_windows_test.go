//go:build windows

package attackpath

import (
	"context"
	"strings"
	"testing"
)

func TestCanonicalDatabasePathDropsVerbatimPrefix(t *testing.T) {
	dir := t.TempDir()
	verbatim := `\\?\` + dir
	got, err := CanonicalDatabasePath(verbatim)
	if err != nil {
		t.Fatalf("CanonicalDatabasePath(%q) failed: %v", verbatim, err)
	}
	if strings.ContainsRune(got, '?') {
		t.Fatalf("CanonicalDatabasePath(%q) = %q, still contains '?'", verbatim, got)
	}
	if !strings.HasSuffix(got, databaseFile) {
		t.Fatalf("CanonicalDatabasePath(%q) = %q, want a path ending in %s", verbatim, got, databaseFile)
	}
}

func TestOpenAcceptsWindowsVerbatimDataDir(t *testing.T) {
	dir := t.TempDir()
	verbatim := dir
	if !strings.HasPrefix(verbatim, `\\?\`) {
		verbatim = `\\?\` + dir
	}
	store, err := Open(context.Background(), verbatim)
	if err != nil {
		t.Fatalf("Open(%q) failed: %v", verbatim, err)
	}
	defer store.Close()

	scope := parentScope(t)
	created, err := store.CreateNode(context.Background(), scope, CreateNode{Title: "win-verbatim"})
	if err != nil {
		t.Fatalf("CreateNode after verbatim Open: %v", err)
	}
	if created.Value.Title != "win-verbatim" {
		t.Fatalf("created title = %q, want win-verbatim", created.Value.Title)
	}
}
