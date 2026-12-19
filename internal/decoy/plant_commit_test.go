package decoy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"canary-guard/internal/ledger"
)

// A deferred constraint lets every statement succeed but fails COMMIT itself.
// Even an empty placeholder must remain invisible at this point.
func TestPlantCommitFailureKeepsPathAbsent(t *testing.T) {
	root := t.TempDir()
	db, err := ledger.Open(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE fail_commit (id TEXT REFERENCES journal(id) DEFERRABLE INITIALLY DEFERRED);
    CREATE TRIGGER break_commit AFTER INSERT ON placements BEGIN
     INSERT INTO fail_commit(id) VALUES ('missing-id');
    END`); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(root, "bait")
	_, err = Plant(db, Options{Node: "edge", Path: name, Kind: "env", BaseURL: "https://example.invalid", Owner: -1})
	if err == nil || !strings.Contains(err.Error(), "FOREIGN KEY constraint failed") {
		t.Fatal("expected deferred constraint failure", err)
	}
	if _, err := os.Lstat(name); !os.IsNotExist(err) {
		t.Fatal("destination appeared before registration commit")
	}
	if rows, err := db.Placements(false); err != nil || len(rows) != 0 {
		t.Fatal("failed registration visible on same connection", err)
	}
	reopened, err := ledger.Open(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if rows, err := reopened.Placements(false); err != nil || len(rows) != 0 {
		t.Fatal("registration survived rollback", err)
	}
}
