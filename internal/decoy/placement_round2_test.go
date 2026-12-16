package decoy

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"canary-guard/internal/ledger"
	"canary-guard/internal/model"
	"canary-guard/internal/privatefile"
	"canary-guard/internal/sensor"
)

// An abrupt exit bypasses every Go defer. The file is already linked, while
// the SQLite registration is still in the process's uncommitted transaction.
func TestCrashBeforeRegistrationCommit(t *testing.T) {
	if os.Getenv("CANARY_TEST_EXIT_BEFORE_COMMIT") == "yes" {
		db, err := ledger.Open("state")
		if err != nil {
			t.Fatal(err)
		}
		path, err := filepath.Abs("bait")
		if err != nil {
			t.Fatal(err)
		}
		stage, err := privatefile.Prepare(path, "", -1)
		if err != nil {
			t.Fatal(err)
		}
		if err = stage.File.Chmod(0); err != nil {
			t.Fatal(err)
		}
		fid, err := sensor.FileID(int(stage.File.Fd()))
		if err != nil {
			t.Fatal(err)
		}
		reg := model.Registration{Placement: model.Placement{ID: model.RandomHex(16), Node: "edge", Path: path, Kind: "env", PlacedAt: time.Now().UTC()}}
		if _, err = content(&reg, Options{Kind: "env", BaseURL: "https://example.invalid"}); err != nil {
			t.Fatal(err)
		}
		err = db.RegisterEmpty(reg, fid, func() error {
			if ok, err := stage.Publish(); !ok || err != nil {
				t.Fatal(err)
			}
			os.Exit(91)
			return nil
		})
		t.Fatal("crash point not reached", err)
	}
	root := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(exe, "-test.run=^TestCrashBeforeRegistrationCommit$")
	child.Dir = root
	child.Env = []string{"CANARY_TEST_EXIT_BEFORE_COMMIT=yes", "TMPDIR=" + root}
	output, err := child.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 91 {
		t.Fatalf("fixture failure: %v, %s", err, output)
	}
	st, err := os.Lstat(filepath.Join(root, "bait"))
	if err != nil || st.Size() != 0 || st.Mode().Perm() != 0 {
		t.Fatal("unregistered data exposed", err)
	}
	db, err := ledger.Open(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Placements(false)
	if err != nil || len(rows) != 0 {
		t.Fatal("uncommitted registration survived crash", err)
	}
}
func TestFillRejectsSubstitutedName(t *testing.T) {
	name := filepath.Join(t.TempDir(), ".env")
	stage, err := privatefile.Prepare(name, "", -1)
	if err != nil {
		t.Fatal(err)
	}
	defer stage.Close()
	if ok, err := stage.Publish(); !ok || err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(name, name+".old"); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(name, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = fill(stage, "fixture", -1); err == nil {
		t.Fatal("did not detect replacement")
	}
	data, err := os.ReadFile(name)
	if err != nil || string(data) != "existing" {
		t.Fatal("overwrote replacement", err)
	}
	st, err := stage.File.Stat()
	if err != nil || st.Size() != 0 {
		t.Fatal("wrote to moved file", err)
	}
}
