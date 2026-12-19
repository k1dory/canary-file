package decoy

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"canary-guard/internal/ledger"
	"canary-guard/internal/privatefile"
	"golang.org/x/sys/unix"
)

func TestPlantRestrictiveUmask(t *testing.T) {
	// Umask is process-wide. Only the child changes it, after setup.
	if os.Getenv("CANARY_TEST_RESTRICTIVE_UMASK") != "yes" {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		child := exec.Command(exe, "-test.run=^TestPlantRestrictiveUmask$")
		child.Env = []string{"CANARY_TEST_RESTRICTIVE_UMASK=yes", "TMPDIR=" + t.TempDir()}
		if output, err := child.CombinedOutput(); err != nil {
			t.Fatalf("umask fixture: %v\n%s", err, output)
		}
		return
	}

	root := t.TempDir()
	db, err := ledger.Open(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	before := unix.Umask(0777)
	defer unix.Umask(before)

	stage, err := privatefile.Prepare(filepath.Join(root, "staged"), "fixture", -1)
	if err != nil {
		t.Fatal(err)
	}
	defer stage.Close()
	st, err := stage.File.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if mode := st.Mode().Perm(); mode != 0600 {
		t.Errorf("staged file mode = %04o, want 0600", mode)
	}

	p, err := Plant(db, Options{Node: "edge", Kind: "file", Path: filepath.Join(root, "bait"), Owner: -1})
	if err != nil {
		t.Fatal(err)
	}
	st, err = os.Stat(p.Path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := st.Mode().Perm(); mode != 0600 {
		t.Errorf("published file mode = %04o, want 0600", mode)
	}
	if data, err := os.ReadFile(p.Path); err != nil || len(data) == 0 {
		t.Fatal("owner cannot read decoy", err)
	}
}
