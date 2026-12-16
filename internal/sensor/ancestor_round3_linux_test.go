package sensor

import (
	"os"
	"os/exec"
	"testing"

	"canary-guard/internal/model"
)

// Model a reused PID by putting the number of our own test child in the
// startup ancestor set. No signal is sent and no PID namespace is modified.
func TestReusedAncestorPID(t *testing.T) {
	child := exec.Command(os.Args[0], "-test.run=^$")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := child.Wait(); err != nil {
			t.Error(err)
		}
	}()
	uid := uint32(11001)
	other := child.Process.Pid
	parent := os.Getppid()
	p := policy{action: "kill", uids: map[uint32]bool{uid: true}, protected: map[int]bool{other: true, parent: true, os.Getpid(): true}}
	target := snapshot{process: model.Process{PID: other, UID: &uid, EUID: &uid}, noNewPrivs: true}
	if why := p.skip(target); why != "" {
		t.Errorf("stale PID still excluded: %s", why)
	}
	for _, pid := range []int{os.Getpid(), parent, 1, 0} {
		target.process.PID = pid
		if why := p.skip(target); why != "protected_pid" {
			t.Errorf("live ancestor or protected PID %d: %s", pid, why)
		}
	}
}
