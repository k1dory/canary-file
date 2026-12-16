package sensor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"canary-guard/internal/model"
	"golang.org/x/sys/unix"
)

type snapshot struct {
	process    model.Process
	caps       uint64
	mixedUID   bool
	permitted  uint64
	noNewPrivs bool
}

func inspect(pid int) (snapshot, error) {
	var s snapshot
	s.process.PID = pid
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return s, err
	}
	var haveCaps, havePPID, havePermitted bool
	for line := range strings.SplitSeq(string(raw), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch key {
		case "Name":
			s.process.Name = clean(value)
		case "PPid":
			s.process.PPID, err = strconv.Atoi(value)
			if err != nil {
				return s, err
			}
			havePPID = true
		case "Uid":
			var ids [4]uint32
			if n, err := fmt.Sscan(value, &ids[0], &ids[1], &ids[2], &ids[3]); err != nil || n != 4 {
				return s, errors.New("bad Uid field")
			}
			s.process.UID = &ids[0]
			s.process.EUID = &ids[1]
			s.mixedUID = ids[0] != ids[1] || ids[0] != ids[2] || ids[0] != ids[3]
		case "NoNewPrivs":
			s.noNewPrivs = value == "1"
		case "CapPrm":
			s.permitted, err = strconv.ParseUint(value, 16, 64)
			if err != nil {
				return s, err
			}
			havePermitted = true
		case "CapEff":
			s.caps, err = strconv.ParseUint(value, 16, 64)
			if err != nil {
				return s, err
			}
			haveCaps = true
		}
	}
	if !haveCaps || !havePermitted || !havePPID || s.process.UID == nil {
		return s, errors.New("incomplete /proc snapshot")
	}
	if exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err == nil {
		s.process.Exe = clean(exe)
	}
	return s, nil
}

func clean(s string) string {
	s = strings.ToValidUTF8(s, "?")
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\n", "?"), "\r", "?")
	if len(s) > 4096 {
		s = strings.ToValidUTF8(s[:4096], "?")
	}
	return s
}

type policy struct {
	action    string
	uids      map[uint32]bool
	protected map[int]bool
}

func buildPolicy(cfg Config) (policy, error) {
	p := policy{cfg.Action, cfg.UIDs, map[int]bool{0: true, 1: true, os.Getpid(): true}}
	me, err := inspect(os.Getpid())
	if err != nil {
		return p, err
	}
	if me.caps&(1<<unix.CAP_SYS_ADMIN) == 0 {
		return p, errors.New("CAP_SYS_ADMIN required to receive other processes' PIDs and pidfds")
	}
	if cfg.Action == "kill" && me.caps&(1<<unix.CAP_KILL) == 0 {
		return p, errors.New("kill mode requires CAP_KILL")
	}
	for pid := os.Getppid(); pid > 1 && !p.protected[pid]; {
		p.protected[pid] = true
		parent, err := inspect(pid)
		if err != nil {
			break
		}
		pid = parent.process.PPID
	}
	return p, nil
}

func (p policy) skip(s snapshot) string {
	switch {
	case s.process.PID <= 1 || p.protected[s.process.PID]:
		return "protected_pid"
	case s.process.UID == nil || s.process.EUID == nil:
		return "identity_unavailable"
	case *s.process.UID == 0 || *s.process.EUID == 0 || s.mixedUID || s.caps != 0 || s.permitted != 0:
		return "privileged_process"
	case !p.uids[*s.process.UID]:
		return "uid_out_of_scope"
	case !s.noNewPrivs:
		return "unconfined_process"
	}
	return ""
}

// Credentials and no_new_privs are per thread. Limit the work for one
// notification and fall back to logging whenever the snapshot is incomplete.
func (p policy) consistentThreads(s snapshot) bool {
	d, err := os.Open(fmt.Sprintf("/proc/%d/task", s.process.PID))
	if err != nil {
		return false
	}
	defer d.Close()
	const maxThreads = 256
	names, err := d.Readdirnames(maxThreads + 1)
	if err != nil || len(names) == 0 || len(names) > maxThreads {
		return false
	}
	for _, name := range names {
		tid, err := strconv.Atoi(name)
		if err != nil {
			return false
		}
		if tid == s.process.PID {
			continue
		}
		thread, err := inspect(tid)
		if err != nil || p.skip(thread) != "" || *thread.process.UID != *s.process.UID {
			return false
		}
	}
	return true
}

func live(pidfd int) bool {
	if pidfd < 0 {
		return false
	}
	p := []unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}
	n, err := unix.Poll(p, 0)
	return err == nil && n == 0 && p[0].Revents == 0
}

// Called only with the pidfd that accompanied this kernel event. A numeric
// PID is never enough to send a signal, even if /proc still contains it.
func (p policy) respond(ctx context.Context, e *model.Event, pid, pidfd int) {
	e.Process = &model.Process{PID: pid}
	wantsKill := p.action == "kill" && model.SignalKind(e.Kind)
	if wantsKill {
		e.Action = "skipped"
	}
	if pid <= 0 || !live(pidfd) {
		e.Reason = "exited_or_no_pidfd"
		return
	}
	s, err := inspect(pid)
	// The second poll prevents reporting the exe/uid of a recycled PID.
	if err != nil || !live(pidfd) {
		e.Reason = "exited_or_unreadable"
		return
	}
	e.Process = &s.process
	if !wantsKill {
		return
	}
	if why := p.skip(s); why != "" {
		e.Reason = why
		return
	}
	if !p.consistentThreads(s) || !live(pidfd) {
		e.Reason = "unstable_process_identity"
		return
	}
	if ctx.Err() != nil {
		e.Reason = "shutting_down"
		return
	}
	err = unix.PidfdSendSignal(pidfd, unix.SIGKILL, nil, 0)
	switch {
	case err == nil:
		e.Action = "sigkill_sent"
	case errors.Is(err, unix.ESRCH):
		e.Reason = "exited_before_signal"
	default:
		e.Action = "signal_failed"
		e.Reason = err.Error()
	}
}
