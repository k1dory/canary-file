package sensor_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"canary-guard/internal/decoy"
	"canary-guard/internal/ledger"
	"canary-guard/internal/model"
	"canary-guard/internal/sensor"
	"golang.org/x/sys/unix"
)

func TestRecoveryAfterExclusiveWatchLock(t *testing.T) {
	if os.Getenv("CANARY_INTEGRATION") != "1" {
		t.Skip("requires disposable Linux container")
	}
	if os.Geteuid() != 0 || os.Getpid() != 1 {
		t.Fatal("run only in the isolated kernel test container")
	}
	root := t.TempDir()
	db, err := ledger.Open(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	p, err := decoy.Plant(db, decoy.Options{Node: "edge", Owner: -1, Kind: "file", Path: filepath.Join(root, "bait")})
	if err != nil {
		t.Fatal(err)
	}
	e := model.NewEvent(p.Node, "file.modify", &p)
	e.Reason = "outcome_unknown"
	e.Process = &model.Process{PID: 12345, Name: "old-worker"}
	data, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("INSERT INTO pending_actions(id,payload) VALUES(?,?)", e.ID, data); err != nil {
		t.Fatal(err)
	}
	lock, err := os.OpenFile(filepath.Join(db.Dir, "watch.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	received := 0
	run := func(node string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		return sensor.Run(ctx, db, sensor.Config{Node: node, Action: "log",
			Emit: func(got model.Event) error {
				received++
				if got.ID != e.ID || got.Action != "logged" || got.Reason != e.Reason || got.Process == nil || got.Process.Name != e.Process.Name {
					t.Fatal("incorrect recovered event")
				}
				return nil
			}, Ready: func(n int, action string) {
				if n != 1 || action != "log" || received != 1 {
					t.Fatal("watch became ready before recovery")
				}
				cancel()
			}})
	}
	if err = run(p.Node); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatal("second watch must be rejected", err)
	}
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if err = run("other"); err == nil {
		t.Fatal("wrong node accepted")
	}
	if s, err := sensor.Status(db); err != nil || received != 0 || s.PendingActions != 1 || s.Events != 0 {
		t.Fatal("intent consumed without exclusive ownership", s, err)
	}
	for i := 0; i < 2; i++ {
		if err = run(p.Node); err != nil {
			t.Fatal(err)
		}
		if s, err := sensor.Status(db); err != nil || received != 1 || s.PendingActions != 0 || s.Events != 1 {
			t.Fatal("lost or duplicated recovered event", s, err)
		}
	}
}
