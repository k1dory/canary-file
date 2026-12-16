package sensor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"canary-guard/internal/ledger"
	"canary-guard/internal/model"
	"golang.org/x/sys/unix"
)

type watcher struct {
	cfg      Config
	db       *ledger.DB
	policy   policy
	ctx      context.Context
	groups   map[string]*target
	failed   map[string]bool
	changed  bool
	stopping map[int]int
}

func (w *watcher) drop(id string) {
	if t := w.groups[id]; t != nil {
		unix.Close(t.fd)
		delete(w.groups, id)
		w.changed = true
	}
}

func (w *watcher) emit(e model.Event) error {
	fresh, err := w.db.Add(e, true)
	if err != nil || !fresh {
		return err
	}
	return w.cfg.Emit(e)
}

func (w *watcher) failedArm(s ledger.Stored, err error) error {
	if w.failed[s.ID] {
		return nil
	}
	w.failed[s.ID] = true
	e := model.NewEvent(w.cfg.Node, "file.unavailable", &s.Placement)
	e.Reason = "cannot_arm"
	fmt.Fprintf(os.Stderr, "cannot arm %q: %v\n", s.Path, err)
	return w.emit(e)
}

func (w *watcher) refresh() error {
	w.releaseSignals(false)
	rows, err := w.db.Placements(true)
	if err != nil {
		return err
	}
	active := make(map[string]bool, len(rows))
	for _, r := range rows {
		if r.Node != w.cfg.Node {
			return errors.New("local placement belongs to a different node, check -node")
		}
		active[r.ID] = true
	}
	for id, t := range w.groups {
		if !active[id] || (t.deleted && drained(t.fd)) {
			w.drop(id)
		}
	}
	for id := range w.failed {
		if !active[id] {
			delete(w.failed, id)
		}
	}
	for _, r := range rows {
		if w.groups[r.ID] != nil {
			continue
		}
		t, err := arm(r)
		if err != nil {
			if err = w.failedArm(r, err); err != nil {
				return err
			}
			continue
		}
		delete(w.failed, r.ID)
		w.groups[r.ID] = t
		w.changed = true
	}
	return w.coverage()
}

// Do not discard an already queued rename or delete if DELETE_SELF was
// delivered in an earlier read of the same queue.
func drained(fd int) bool {
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	count, err := unix.Poll(poll, 0)
	return err == nil && count == 0
}

func (w *watcher) coverage() error {
	if !w.changed {
		return nil
	}
	armed := make(map[string]bool, len(w.groups))
	for id := range w.groups {
		armed[id] = true
	}
	w.changed = false
	return w.db.SetArmed(armed)
}

func (w *watcher) handle(t *target, n notification) error {
	retained := false
	defer func() {
		if n.pidfd >= 0 && !retained {
			unix.Close(n.pidfd)
		}
	}()
	if n.mask&unix.FAN_Q_OVERFLOW != 0 {
		w.drop(t.p.ID)
		e := model.NewEvent(w.cfg.Node, "sensor.overflow", nil)
		e.Reason = "events_lost"
		return w.emit(e)
	}
	if n.mask&unix.FAN_DELETE_SELF != 0 && n.fid == t.fid {
		// Unlink of one name is insufficient. Only teardown of the marked
		// inode ends data monitoring, possibly after its last open handle.
		t.deleted = true
		return nil
	}
	if n.mask&(unix.FAN_MOVE_SELF|unix.FAN_DELETE_SELF) != 0 {
		w.drop(t.p.ID)
		e := model.NewEvent(w.cfg.Node, "file.parent_lost", &t.p)
		w.policy.respond(w.ctx, &e, n.pid, n.pidfd)
		return w.emit(e)
	}
	events := t.classify(n)
	if n.pid == os.Getpid() {
		return nil
	}
	for i := range events {
		if w.ctx.Err() != nil {
			return nil
		}
		e := &events[i]
		sent, err := w.react(e, n)
		if sent && len(w.stopping) < 256 {
			if w.stopping == nil {
				w.stopping = map[int]int{}
			}
			w.stopping[n.pid] = n.pidfd
			retained = true
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (w *watcher) react(e *model.Event, n notification) (bool, error) {
	if w.policy.action != "kill" || !model.SignalKind(e.Kind) {
		w.policy.respond(w.ctx, e, n.pid, n.pidfd)
		return false, w.emit(*e)
	}
	// Record process metadata in the intent. Check policy again with a fresh
	// snapshot under the writer lock immediately before any signal.
	s, observed := observeProcess(e, n.pid, n.pidfd)
	if w.signalPending(n.pid) {
		e.Reason = "signal_pending"
	} else if observed {
		e.Reason = w.policy.skip(s)
	}
	if e.Reason != "" {
		e.Action = "skipped"
		return false, w.emit(*e)
	}
	active, err := w.db.Respond(w.ctx, e, func() { w.policy.respond(w.ctx, e, n.pid, n.pidfd) })
	sent := e.Action == "sigkill_sent"
	if err != nil {
		if errors.Is(err, context.Canceled) && !sent {
			return false, nil
		}
		return sent, err
	}
	if !active {
		e.Action, e.Reason = "skipped", "retired"
		return false, w.emit(*e)
	}
	return sent, w.cfg.Emit(*e)
}

// Two watched placements may report one rename. Only suppress a second
// response after a signal was actually sent to that still-live process.
// A retained descriptor is only polled or closed, never used to signal.
func (w *watcher) signalPending(pid int) bool {
	fd, ok := w.stopping[pid]
	if !ok {
		return false
	}
	if live(fd) {
		return true
	}
	unix.Close(fd)
	delete(w.stopping, pid)
	return false
}

func (w *watcher) releaseSignals(all bool) {
	for pid, fd := range w.stopping {
		if all || !live(fd) {
			unix.Close(fd)
			delete(w.stopping, pid)
		}
	}
}

func (w *watcher) batch(t *target, data []byte) error {
	// The kernel has already installed every pidfd in the batch. Close the
	// remainder without acting after cancellation, mark loss or a log error.
	var first error
	for len(data) > 0 {
		n, size, err := decode(data)
		if err != nil {
			if n.pidfd >= 0 {
				unix.Close(n.pidfd)
			}
			return errors.Join(first, err)
		}
		if first == nil && w.ctx.Err() == nil && w.groups[t.p.ID] == t {
			first = w.handle(t, n)
		} else if n.pidfd >= 0 {
			unix.Close(n.pidfd)
		}
		data = data[size:]
	}
	return first
}

func (w *watcher) loop() error {
	buf := make([]byte, 64*1024)
	next := time.Now().Add(time.Second)
	for w.ctx.Err() == nil {
		if !time.Now().Before(next) {
			if err := w.refresh(); err != nil {
				return err
			}
			next = time.Now().Add(time.Second)
		}
		poll := make([]unix.PollFd, 0, len(w.groups))
		targets := make([]*target, 0, len(w.groups))
		for _, t := range w.groups {
			poll = append(poll, unix.PollFd{Fd: int32(t.fd), Events: unix.POLLIN})
			targets = append(targets, t)
		}
		count, err := unix.Poll(poll, 200)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if count == 0 {
			continue
		}
		for i, p := range poll {
			if p.Revents == 0 || w.ctx.Err() != nil {
				continue
			}
			if p.Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
				return errors.New("fanotify descriptor failed")
			}
			t := targets[i]
			n, err := unix.Read(t.fd, buf)
			if err == unix.EINTR || err == unix.EAGAIN {
				continue
			}
			if err != nil {
				return err
			}
			if n == 0 {
				return errors.New("fanotify descriptor closed")
			}
			if err = w.batch(t, buf[:n]); err != nil {
				return err
			}
		}
		if err = w.coverage(); err != nil {
			return err
		}
	}
	return nil
}

func Run(ctx context.Context, db *ledger.DB, cfg Config) error {
	if err := cfg.validate(); err != nil {
		return err
	}
	p, err := buildPolicy(cfg)
	if err != nil {
		return err
	}
	defer p.close()
	lock, err := os.OpenFile(filepath.Join(db.Dir, "watch.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fmt.Errorf("watch already running or lock unavailable: %w", err)
	}
	if err = db.CheckNode(cfg.Node); err != nil {
		return err
	}
	if err = db.RecoverActions(ctx, cfg.Emit); err != nil {
		return fmt.Errorf("recover pending actions: %w", err)
	}
	w := &watcher{ctx: ctx, cfg: cfg, db: db, policy: p, groups: map[string]*target{}, failed: map[string]bool{}, changed: true}
	defer func() {
		w.releaseSignals(true)
		for id := range w.groups {
			w.drop(id)
		}
	}()
	if err = w.refresh(); err != nil {
		return err
	}
	if len(w.groups)+len(w.failed) == 0 {
		return errors.New("no active local decoys")
	}
	if cfg.Ready != nil {
		cfg.Ready(len(w.groups), p.effectiveAction())
	}
	return w.loop()
}
