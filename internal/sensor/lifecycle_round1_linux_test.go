package sensor_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"canary-guard/internal/decoy"
	"canary-guard/internal/ledger"
	"canary-guard/internal/model"
	"canary-guard/internal/sensor"
)

// Exercise refresh boundaries in log mode. A blocked notification callback
// makes an earlier unrelated rename wait in the original kernel queue.
func TestLiveRefresh(t *testing.T) {
	if os.Getenv("CANARY_INTEGRATION") != "1" {
		t.Skip("requires disposable Linux container")
	}
	if os.Geteuid() != 0 || os.Getpid() != 1 {
		t.Fatal("run only in the isolated kernel test container")
	}
	for _, scenario := range []string{"previous-name", "retry", "retired-parent", "live-name", "hard-link"} {
		t.Run(scenario, func(t *testing.T) {
			root := t.TempDir()
			db, err := ledger.Open(filepath.Join(root, "state"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			plant := func(name string) model.Placement {
				t.Helper()
				if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
					t.Fatal(err)
				}
				p, err := decoy.Plant(db, decoy.Options{Node: "test-host", Owner: -1, Kind: "file", Path: name})
				if err != nil {
					t.Fatal(err)
				}
				return p
			}
			a := plant(filepath.Join(root, "active", "a"))
			bName := filepath.Join(root, "other", "b")
			var b model.Placement
			if scenario == "retry" || scenario == "retired-parent" {
				b = plant(bName)
			}
			if scenario == "retry" {
				if err = os.Rename(b.Path, b.Path+".away"); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			ready := make(chan int, 1)
			events := make(chan model.Event, 64)
			resume := make(chan struct{})
			done := make(chan struct{})
			var watchErr error
			go func() {
				defer close(done)
				watchErr = sensor.Run(ctx, db, sensor.Config{Node: a.Node, Action: "log", Ready: func(n int, _ string) { ready <- n }, Emit: func(e model.Event) error {
					events <- e
					if scenario == "previous-name" && e.Kind == "file.read" && e.Placement.ID == a.ID {
						select {
						case <-resume:
						case <-ctx.Done():
						}
					}
					return nil
				}})
			}()
			defer func() {
				cancel()
				<-done
				if watchErr != nil {
					t.Errorf("watch unexpectedly stopped: %v", watchErr)
				}
			}()
			select {
			case <-ready:
			case <-done:
				t.Fatal(watchErr)
			case <-time.After(4 * time.Second):
				t.Fatal("not ready")
			}
			child := func(op, name string) {
				t.Helper()
				exe, err := os.Executable()
				if err != nil {
					t.Fatal(err)
				}
				cmd := exec.Command(exe, "-test.run=^TestDecoyChild$")
				cmd.Env = []string{"CANARY_TEST_OP=" + op, "CANARY_TEST_FILE=" + name}
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("fixture %s: %v %s", op, err, out)
				}
			}
			await := func(kind, id string) {
				t.Helper()
				timer := time.NewTimer(2 * time.Second)
				defer timer.Stop()
				for {
					select {
					case e := <-events:
						if e.Kind == "file.replace" && scenario == "previous-name" && e.Placement.ID == b.ID {
							t.Fatal("unrelated queued rename attributed to a later registration")
						}
						if e.Kind == kind && e.Placement.ID == id {
							return
						}
					case <-done:
						t.Fatal(watchErr)
					case <-timer.C:
						t.Fatal("lost", kind)
					}
				}
			}
			switch scenario {
			case "previous-name":
				child("read", a.Path)
				await("file.read", a.ID)
				name := filepath.Join(filepath.Dir(a.Path), "new")
				child("replace", name)
				if err = os.Remove(name); err != nil {
					t.Fatal(err)
				}
				b = plant(name)
				close(resume)
				time.Sleep(1300 * time.Millisecond)
				child("read", b.Path)
				await("file.read", b.ID)
			case "retry":
				if err = os.Rename(b.Path+".away", b.Path); err != nil {
					t.Fatal(err)
				}
				time.Sleep(1450 * time.Millisecond)
				child("read", b.Path)
				await("file.read", b.ID)
			case "retired-parent":
				if _, err = db.Retire(model.Retirement{Node: b.Node, ID: model.RandomHex(16), PlacementID: b.ID, At: time.Now().UTC()}, true); err != nil {
					t.Fatal(err)
				}
				time.Sleep(1450 * time.Millisecond)
				if err = os.Rename(filepath.Dir(b.Path), filepath.Dir(b.Path)+".old"); err != nil {
					t.Fatal(err)
				}
				child("read", a.Path)
				await("file.read", a.ID)
			case "hard-link":
				if err = os.Link(a.Path, a.Path+".alias"); err != nil {
					t.Fatal(err)
				}
				child("delete", a.Path)
				await("file.delete", a.ID)
				child("modify", a.Path+".alias")
				await("file.modify", a.ID)
			case "live-name":
				child("rename", a.Path)
				await("file.rename", a.ID)
				child("replace", a.Path+".moved")
				await("file.replace", a.ID)
			}
		})
	}
}
