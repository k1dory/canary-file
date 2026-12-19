package decoy

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"canary-guard/internal/ledger"
	"canary-guard/internal/model"
	"canary-guard/internal/privatefile"
)

func registeredFixture(t *testing.T, root string) (*ledger.DB, model.Placement, *privatefile.Staged) {
	t.Helper()
	db, err := ledger.Open(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	path := filepath.Join(root, "bait")
	r := model.Registration{Placement: model.Placement{ID: model.RandomHex(16), Node: "edge", Path: path, Kind: "env"}}
	data, err := content(&r, Options{Kind: r.Kind, BaseURL: "https://example.invalid"})
	if err != nil {
		t.Fatal(err)
	}
	stage, err := privatefile.Prepare(path, data, -1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stage.Close)
	p, err := registerStaged(db, r, stage)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("name visible before publication", err)
	}
	return db, p, stage
}

// Exit between the actual registration and publication steps, bypassing
// every Go defer. Reopening the ledger also checks the durable node binding.
func TestCrashAfterRegistrationBeforePublication(t *testing.T) {
	if os.Getenv("CANARY_TEST_EXIT_AFTER_COMMIT") == "yes" {
		root, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		registeredFixture(t, root)
		os.Exit(91)
	}
	root := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(exe, "-test.run=^TestCrashAfterRegistrationBeforePublication$")
	child.Dir = root
	child.Env = []string{"CANARY_TEST_EXIT_AFTER_COMMIT=yes", "TMPDIR=" + root}
	output, err := child.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 91 {
		t.Fatalf("fixture failure: %v, %s", err, output)
	}
	if _, err := os.Lstat(filepath.Join(root, "bait")); !os.IsNotExist(err) {
		t.Fatal("unpublished destination exists", err)
	}
	db, err := ledger.OpenExisting(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Placements(true)
	if err != nil || len(rows) != 1 || rows[0].Identity == "" || filepath.Base(rows[0].Path) != "bait" {
		t.Fatal("committed registration missing after exit", err)
	}
	var n int
	if err := db.QueryRow("SELECT count(*) FROM digests WHERE placement=?", rows[0].ID).Scan(&n); err != nil || n != 5 {
		t.Fatal("incomplete digest index", err)
	}
}

func TestRetireBetweenRegistrationAndPublication(t *testing.T) {
	db, p, stage := registeredFixture(t, t.TempDir())
	operator, err := ledger.OpenExisting(db.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer operator.Close()
	r := model.Retirement{ID: model.RandomHex(16), Node: p.Node, PlacementID: p.ID, At: time.Now().UTC()}
	if _, err := operator.Retire(r, true); err != nil {
		t.Fatal(err)
	}
	if err := publishRegistered(db, p, stage.Publish); err == nil || !strings.Contains(err.Error(), p.ID) {
		t.Fatal("retirement not reported", err)
	}
	if _, err := os.Lstat(p.Path); !os.IsNotExist(err) {
		t.Fatal("published after retirement", err)
	}
}

func TestPublicationConflictRetiresOnlyUnlinkedPlacement(t *testing.T) {
	for _, step := range []string{"before-link", "after-link", "retirement-failed"} {
		t.Run(step, func(t *testing.T) {
			db, p, stage := registeredFixture(t, t.TempDir())
			if step == "retirement-failed" {
				if _, err := db.Exec(`CREATE TRIGGER fail_retire BEFORE UPDATE OF retired_at ON placements
					BEGIN SELECT RAISE(ABORT, 'fixture retirement failed'); END`); err != nil {
					t.Fatal(err)
				}
			}
			substitute := func() {
				t.Helper()
				if err := os.WriteFile(p.Path, []byte("existing"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			publish := stage.Publish
			if step == "after-link" {
				publish = func() (bool, error) {
					if linked, err := stage.Publish(); !linked || err != nil {
						t.Fatal("fixture publication failed", err)
					}
					if err := os.Rename(p.Path, p.Path+".old"); err != nil {
						t.Fatal(err)
					}
					substitute()
					return true, stage.Verify()
				}
			} else {
				substitute()
			}
			err := publishRegistered(db, p, publish)
			if err == nil || !strings.Contains(err.Error(), p.ID) {
				t.Fatal("missing placement ID in failure", err)
			}
			if step == "retirement-failed" && !strings.Contains(err.Error(), "fixture retirement failed") {
				t.Fatal("retirement failure lost", err)
			}
			if data, err := os.ReadFile(p.Path); err != nil || string(data) != "existing" {
				t.Fatal("replacement modified", err)
			}
			if active, err := db.ActiveLocal(p.ID); err != nil || active != (step != "before-link") {
				t.Fatal("unexpected placement activity", active, err)
			}
		})
	}
}
