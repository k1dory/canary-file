package sensor

import (
	"io"
	"os"
	"os/exec"
	"testing"

	"canary-guard/internal/model"
	"golang.org/x/sys/unix"
)

// Our child is not in the current parent chain. Use its real pidfd as a
// stand-in for a still-live launcher after reparenting, then let it exit.
// The second snapshot models a new task using that same numeric PID.
func TestReusedAncestorPID(t *testing.T) {
	if os.Getenv("CANARY_TEST_ANCESTOR") == "1" {
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	child := exec.Command(os.Args[0], "-test.run=^TestReusedAncestorPID$")
	child.Env = append(os.Environ(), "CANARY_TEST_ANCESTOR=1")
	input, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		input.Close()
		if child.ProcessState == nil {
			child.Wait()
		}
	}()
	uid := uint32(11001)
	other := child.Process.Pid
	fd, err := unix.PidfdOpen(other, 0)
	if err != nil {
		t.Fatal(err)
	}
	p := policy{action: "kill", uids: map[uint32]bool{uid: true}, protected: map[int]int{other: fd}}
	defer p.close()
	target := snapshot{process: model.Process{PID: other, UID: &uid, EUID: &uid}, noNewPrivs: true}
	if why := p.skip(target); why != "protected_pid" {
		t.Errorf("live former ancestor lost protection: %s", why)
	}
	input.Close()
	if err = child.Wait(); err != nil {
		t.Fatal(err)
	}
	if why := p.skip(target); why != "" {
		t.Errorf("stale PID still excluded: %s", why)
	}
	if _, exists := p.protected[other]; exists {
		t.Fatal("unneeded descriptor retained")
	}
	for _, pid := range []int{os.Getpid(), 1, 0} {
		target.process.PID = pid
		if why := p.skip(target); why != "protected_pid" {
			t.Errorf("protected PID %d: %s", pid, why)
		}
	}
}

func TestAncestorProbeFailureSkipsAction(t *testing.T) {
	uid := uint32(11001)
	pid := os.Getpid() + 1
	p := policy{action: "kill", uids: map[uint32]bool{uid: true}, protected: map[int]int{pid: -1}}
	target := snapshot{process: model.Process{PID: pid, UID: &uid, EUID: &uid}, noNewPrivs: true}
	if why := p.skip(target); why != "unstable_process_identity" {
		t.Fatal("invalid descriptor treated as exit", why)
	}
	p.ancestryUnknown = true
	if p.effectiveAction() != "log" {
		t.Fatal("partial startup reported kill mode")
	}
	if why := p.skip(target); why != "ancestor_identity_unavailable" {
		t.Fatal("partial startup allowed an action", why)
	}
}

func TestAncestorCleanup(t *testing.T) {
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		t.Fatal(err)
	}
	p := policy{protected: map[int]int{os.Getpid(): fd}}
	p.close()
	if len(p.protected) != 0 {
		t.Fatal("protected map not cleared")
	}
	if _, err = unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != unix.EBADF {
		t.Fatalf("descriptor remains open: %v", err)
	}
	p.close()
}

func TestCaptureParentIdentity(t *testing.T) {
	parent := os.Getppid()
	ids, err := ancestors()
	p := policy{action: "kill", protected: ids}
	defer p.close()
	if err != nil {
		t.Fatal(err)
	}
	if parent <= 1 {
		if len(ids) != 0 {
			t.Fatal("unexpected descriptors for namespace init")
		}
		return
	}
	if fd, ok := ids[parent]; !ok || !live(fd) {
		t.Fatal("live parent not captured")
	}
	if why := p.skip(snapshot{process: model.Process{PID: parent}}); why != "protected_pid" {
		t.Fatal("unprotected parent", why)
	}
}
