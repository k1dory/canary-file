package sensor_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"canary-guard/internal/decoy"
	"canary-guard/internal/ledger"
	"canary-guard/internal/model"
	"canary-guard/internal/sensor"
)

const allowedUID = 55001

// Only these transient children are ever targeted by the integration test.
func TestDecoyChild(t *testing.T) {
	op := os.Getenv("CANARY_TEST_OP")
	if op == "" {
		t.Skip("test helper")
	}
	name := os.Getenv("CANARY_TEST_FILE")
	var err error
	switch op {
	case "read":
		_, err = os.ReadFile(name)
	case "modify":
		err = os.WriteFile(name, []byte("test\n"), 0600)
	case "rename":
		err = os.Rename(name, name+".moved")
	case "replace", "replace-again":
		temp := name + ".temporary"
		if err = os.WriteFile(temp, []byte("unrelated"), 0600); err == nil {
			err = os.Rename(temp, name)
		}
	case "delete":
		err = os.Remove(name)
	default:
		t.Fatal("unknown operation")
	}
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(700 * time.Millisecond)
}

func TestLiveKernel(t *testing.T) {
	if os.Getenv("CANARY_INTEGRATION") != "1" {
		t.Skip("requires disposable privileged Linux test container")
	}
	if os.Geteuid() != 0 || os.Getpid() != 1 {
		t.Fatal("only run as PID 1 inside an isolated test container")
	}
	for _, tc := range []struct {
		op, mode, kind, action string
		uid                    uint32
	}{
		{"read", "kill", "file.read", "logged", allowedUID},
		{"modify", "kill", "file.modify", "sigkill_sent", allowedUID},
		{"rename", "kill", "file.rename", "sigkill_sent", allowedUID},
		{"replace", "kill", "file.replace", "sigkill_sent", allowedUID},
		{"delete", "kill", "file.delete", "logged", allowedUID},
		{"modify", "log", "file.modify", "logged", allowedUID},
		{"rename", "kill", "file.rename", "skipped", allowedUID + 1},
		{"modify", "kill", "file.modify", "skipped", 0},
	} {
		t.Run(fmt.Sprintf("%s-%s-%d", tc.op, tc.mode, tc.uid), func(t *testing.T) {
			root, err := os.MkdirTemp("/scratch", "case-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(root)
			if err := os.Chmod(root, 0711); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(root, "baits")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chown(dir, int(tc.uid), -1); err != nil {
				t.Fatal(err)
			}
			db, err := ledger.Open(filepath.Join(root, "state"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			name := filepath.Join(dir, "bait")
			p, err := decoy.Plant(db, decoy.Options{Path: name, Node: "linux-01", Kind: "file", Owner: int(tc.uid)})
			if err != nil {
				t.Fatal(err)
			}
			// Capture the original intent independently of the final journal row.
			if tc.action == "sigkill_sent" {
				if _, err := db.Exec(`CREATE TEMP TABLE recorded_intents(id TEXT PRIMARY KEY, payload BLOB);
				 CREATE TEMP TRIGGER capture_intent AFTER INSERT ON pending_actions BEGIN
				 INSERT INTO recorded_intents VALUES (NEW.id, NEW.payload); END`); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			ready := make(chan int, 1)
			results := make(chan model.Event, 32)
			done := make(chan struct{})
			var watchErr error
			go func() {
				defer close(done)
				watchErr = sensor.Run(ctx, db, sensor.Config{Node: p.Node, Action: tc.mode, UIDs: map[uint32]bool{allowedUID: true},
					Ready: func(n int, _ string) { ready <- n }, Emit: func(e model.Event) error {
						results <- e
						return nil
					}})
			}()
			defer func() {
				cancel()
				<-done
				if watchErr != nil {
					t.Errorf("watch: %v", watchErr)
				}
			}()
			select {
			case n := <-ready:
				if n != 1 {
					t.Fatalf("armed: %d", n)
				}
			case <-done:
				t.Fatal(watchErr)
			case <-time.After(4 * time.Second):
				t.Fatal("watch did not start")
			}
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			child := func(op string) (int, error) {
				cmd := exec.Command(exe, "-test.run=^TestDecoyChild$")
				cmd.Env = []string{"CANARY_TEST_OP=" + op, "CANARY_TEST_FILE=" + name}
				cmd.Stdout = os.Stdout
				cmd.Stderr = os.Stderr
				if tc.uid != 0 {
					cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: tc.uid, Gid: tc.uid}}
				}
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				return cmd.Process.Pid, cmd.Wait()
			}
			pid, err := child(tc.op)
			if tc.action == "sigkill_sent" {
				var x *exec.ExitError
				if !errors.As(err, &x) || x.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
					t.Errorf("child was not killed, wait=%v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			timer := time.NewTimer(3 * time.Second)
			defer timer.Stop()
			for {
				select {
				case e := <-results:
					t.Logf("kind=%s action=%s reason=%s from=%s to=%s process=%+v", e.Kind, e.Action, e.Reason, e.From, e.To, e.Process)
					if e.Kind != tc.kind {
						continue
					}
					if e.Process == nil || e.Process.PID != pid || e.Process.UID == nil || *e.Process.UID != tc.uid || e.Process.Name == "" || e.Action != tc.action || e.Placement.ID != p.ID {
						t.Fatalf("unexpected event: %+v", e)
					}
					if tc.action == "sigkill_sent" {
						var raw []byte
						if err := db.QueryRow("SELECT payload FROM recorded_intents WHERE id=?", e.ID).Scan(&raw); err != nil {
							t.Fatal("missing intent", err)
						}
						var intent model.Event
						if err := json.Unmarshal(raw, &intent); err != nil || intent.ID != e.ID || !intent.At.Equal(e.At) ||
							intent.Process == nil || intent.Process.PID != pid || intent.Process.UID == nil || *intent.Process.UID != tc.uid ||
							intent.Process.Name == "" || intent.From != e.From || intent.To != e.To || intent.Reason != "outcome_unknown" {
							t.Fatal("incomplete intent metadata", err)
						}
					}
					if tc.op == "rename" && (e.From != name || e.To != name+".moved") {
						t.Fatal("rename paths lost")
					}
					if tc.op == "replace" {
						if e.To != name || e.From != name+".temporary" {
							t.Fatal("replacement paths lost")
						}
						if _, err := child("replace-again"); err != nil {
							t.Fatal("signal to replacement file owner", err)
						}
						if _, err := child("modify"); err != nil {
							t.Fatal("watch followed an unrelated inode", err)
						}
					}
					return
				case <-done:
					t.Fatal(watchErr)
				case <-timer.C:
					t.Fatal("missing", tc.kind)
				}
			}
		})
	}
}
