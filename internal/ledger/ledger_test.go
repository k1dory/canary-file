package ledger

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPermissionsAndNodeBinding(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "state")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0755); err != nil {
		t.Fatal(err)
	}
	if db, err := Open(path); err == nil {
		db.Close()
		t.Fatal("public state accepted")
	}
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if db, err := Open(filepath.Join(root, "link")); err == nil {
		db.Close()
		t.Fatal("symlink accepted")
	}
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.BindNode("server-1"); err != nil {
		t.Fatal(err)
	}
	if err = db.BindNode("server-2"); err == nil {
		t.Fatal("node changed")
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	if err = os.Link(filepath.Join(path, "canary.db"), filepath.Join(root, "other.db")); err != nil {
		t.Fatal(err)
	}
	if db, err = Open(path); err == nil {
		db.Close()
		t.Fatal("multiply linked DB accepted")
	}
}
