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

// A mount or directory restored after startup must recover without a restart.
func TestLiveZeroCoverage(t *testing.T) {
	if os.Getenv("CANARY_INTEGRATION") != "1" {
		t.Skip("requires disposable Linux container")
	}
	if os.Geteuid() != 0 || os.Getpid() != 1 {
		t.Fatal("only run as PID 1 in an isolated container")
	}
	root := t.TempDir()
	db, err := ledger.Open(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	name := filepath.Join(root, "bait")
	_, err = decoy.Plant(db, decoy.Options{Node: "test-host", Owner: -1, Kind: "file", Path: name})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(name, name+".away"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	ready := make(chan int, 1)
	events := make(chan model.Event, 32)
	done := make(chan struct{})
	var watchErr error
	go func() {
		defer close(done)
		watchErr = sensor.Run(ctx, db, sensor.Config{Node: "test-host", Action: "log", Ready: func(n int, _ string) { ready <- n }, Emit: func(e model.Event) error { events <- e; return nil }})
	}()
	defer func() {
		cancel()
		<-done
		if watchErr != nil {
			t.Errorf("watch stopped: %v", watchErr)
		}
	}()
	select {
	case <-done:
		t.Fatal("watcher exited during temporary outage")
	case <-ctx.Done():
		t.Fatal("watcher did not start")
	case n := <-ready:
		if n != 0 {
			t.Fatal("expected zero initial coverage")
		}
	}
	check := func(want bool) {
		t.Helper()
		for {
			report, err := sensor.Status(db)
			if err != nil || len(report.Files) != 1 {
				t.Fatal("missing status", err)
			}
			if report.WatchLockHeld && report.Files[0].Armed == want {
				return
			}
			select {
			case <-time.After(50 * time.Millisecond):
			case <-ctx.Done():
				t.Fatal("unexpected coverage")
			}
		}
	}
	check(false)
	time.Sleep(1200 * time.Millisecond)
	if err = os.Rename(name+".away", name); err != nil {
		t.Fatal(err)
	}
	check(true)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(ctx, exe, "-test.run=^TestDecoyChild$")
	child.Env = []string{"CANARY_TEST_OP=read", "CANARY_TEST_FILE=" + name}
	if err = child.Run(); err != nil {
		t.Fatal(err)
	}
	failures := 0
	for {
		select {
		case e := <-events:
			switch e.Kind {
			case "file.unavailable":
				failures++
			case "file.read":
				if failures != 1 {
					t.Errorf("repeated diagnostics: %d", failures)
				}
				return
			}
		case <-ctx.Done():
			t.Fatal("watch did not recover")
		}
	}
}
