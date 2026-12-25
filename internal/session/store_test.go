package session

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStoreSaveAndLastSession(t *testing.T) {
	dir := t.TempDir()
	fallback := ProfilePath(dir, "vpn.example.com", "443", "alice")
	store, err := Open(dir, "", fallback)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if store.Saved() {
		t.Fatal("expected Saved() == false before Save")
	}
	if err := store.Save([]byte(`{"token":"abc"}`)); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if !store.Saved() {
		t.Fatal("expected Saved() == true after Save")
	}
	last, err := LastSessionPath(dir, "easyconnect")
	if err != nil {
		t.Fatalf("LastSessionPath: %v", err)
	}
	if last != store.Path() {
		t.Fatalf("last-session = %q, want %q", last, store.Path())
	}
	// Concurrent modification should be rejected.
	if err := os.WriteFile(store.Path(), []byte(`{"token":"other"}`), 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := store.Save([]byte(`{"token":"def"}`)); err == nil {
		t.Fatal("expected concurrent modification error")
	}
}

func TestStoreRejectsReservedLastSessionPath(t *testing.T) {
	dir := t.TempDir()
	if _, err := Open(dir, filepath.Join(dir, "last-session"), ""); err == nil {
		t.Fatal("expected error for reserved last-session path")
	}
}
