package sensor

import (
	"errors"
	"fmt"
	"path/filepath"

	"canary-guard/internal/ledger"
	"canary-guard/internal/model"
	"golang.org/x/sys/unix"
)

// A group belongs to one registration for its entire life. In particular,
// a queued directory event can never refer to a subsequently planted name.
type target struct {
	p       model.Placement
	key     entry
	current entry
	fid     string
	fd      int
	deleted bool
}

func mark(group, fd int, mask uint64, flags uint) error {
	// procfs resolves the pinned object. Some kernels reject the equivalent
	// fanotify_mark with an empty pathname on an O_PATH descriptor.
	return unix.FanotifyMark(group, unix.FAN_MARK_ADD|flags, mask, unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", fd))
}

func arm(s ledger.Stored) (*target, error) {
	parent, base := filepath.Split(s.Path)
	dir, err := unix.Open(filepath.Clean(parent), unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dir)
	did, err := FileID(dir)
	if err != nil {
		return nil, err
	}
	f, err := unix.Openat(dir, base, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(f)
	id, err := FileID(f)
	if err != nil {
		return nil, err
	}
	if id != s.Identity {
		return nil, errors.New("original file handle changed")
	}
	flags := uint(unix.FAN_NONBLOCK | unix.FAN_CLOEXEC | unix.FAN_REPORT_DFID_NAME_TARGET | unix.FAN_REPORT_PIDFD)
	fd, err := unix.FanotifyInit(flags, unix.O_RDONLY|unix.O_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("fanotify_init (need PIDFD and DFID_NAME_TARGET): %w", err)
	}
	installed := false
	defer func() {
		if !installed {
			unix.Close(fd)
		}
	}()
	if err = mark(fd, dir, unix.FAN_RENAME|unix.FAN_DELETE|unix.FAN_MOVE_SELF|unix.FAN_DELETE_SELF|unix.FAN_ONDIR, unix.FAN_MARK_ONLYDIR); err != nil {
		return nil, fmt.Errorf("mark parent (FAN_RENAME required): %w", err)
	}
	if err = mark(fd, f, unix.FAN_ACCESS|unix.FAN_OPEN|unix.FAN_MODIFY|unix.FAN_ATTRIB|unix.FAN_DELETE_SELF, 0); err != nil {
		return nil, fmt.Errorf("mark file: %w", err)
	}
	if fileStatus(s.Path, id) != "original" {
		return nil, errors.New("placement changed while arming")
	}
	installed = true
	k := entry{did, base}
	return &target{p: s.Placement, key: k, current: k, fid: id, fd: fd}, nil
}

func (t *target) path(k entry) string {
	if k.dir != t.key.dir || k.name == "" {
		return ""
	}
	return clean(filepath.Join(filepath.Dir(t.p.Path), k.name))
}

func (t *target) classify(n notification) []model.Event {
	var out []model.Event
	add := func(kind, from, to string) {
		e := model.NewEvent(t.p.Node, kind, &t.p)
		e.From, e.To = from, to
		out = append(out, e)
	}
	if n.mask&unix.FAN_RENAME != 0 {
		from, to := t.path(n.old), t.path(n.new)
		if n.fid == t.fid {
			add("file.rename", from, to)
			// Track the original entry on moves within this marked directory.
			// A rename of an additional hard link does not move the original.
			if n.old == t.current || n.new == t.key {
				t.current = entry{}
				if to != "" {
					t.current = n.new
				}
			}
		} else if n.fid != "" && t.current.name != "" && n.new == t.current {
			add("file.replace", from, to)
			t.current = entry{}
		}
		return out
	}
	if n.fid != t.fid {
		return nil
	}
	if n.mask&unix.FAN_DELETE != 0 {
		if n.path == t.current {
			t.current = entry{}
		}
		add("file.delete", t.path(n.path), "")
		return out
	}
	from := t.path(n.path)
	// The kernel can coalesce multiple operations on the same file.
	if n.mask&unix.FAN_MODIFY != 0 {
		add("file.modify", from, "")
	}
	if n.mask&unix.FAN_ACCESS != 0 {
		add("file.read", from, "")
	}
	if n.mask&unix.FAN_ATTRIB != 0 {
		add("file.metadata", from, "")
	}
	if n.mask&unix.FAN_OPEN != 0 && len(out) == 0 {
		add("file.open", from, "")
	}
	return out
}
