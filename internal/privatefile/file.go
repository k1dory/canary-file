// Package privatefile creates a complete file without following or replacing
// an existing destination. The parent stays pinned through publication.
package privatefile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

type Staged struct {
	File    *os.File
	parent  *os.File
	name    string
	base    string
	install func() error
	cleanup func()
}

func Prepare(name, contents string, owner int) (*Staged, error) {
	if name == "" {
		return nil, errors.New("empty destination")
	}
	abs, err := filepath.Abs(name)
	if err != nil {
		return nil, err
	}
	parent, err := os.Open(filepath.Dir(abs))
	if err != nil {
		return nil, err
	}
	s := &Staged{parent: parent, name: abs, base: filepath.Base(abs)}
	ready := false
	defer func() {
		if !ready {
			s.Close()
		}
	}()
	var info unix.Stat_t
	err = unix.Fstatat(int(parent.Fd()), s.base, &info, unix.AT_SYMLINK_NOFOLLOW)
	if err == nil {
		return nil, fmt.Errorf("%q: %w", name, os.ErrExist)
	}
	if !errors.Is(err, unix.ENOENT) {
		return nil, err
	}
	if err = s.create(); err != nil {
		return nil, err
	}
	if _, err = s.File.WriteString(contents); err != nil {
		return nil, err
	}
	// Restore owner access masked by umask before transferring ownership.
	if err = s.File.Chmod(0600); err != nil {
		return nil, err
	}
	if owner >= 0 {
		if err = s.File.Chown(owner, -1); err != nil {
			return nil, err
		}
	}
	if err = s.File.Sync(); err != nil {
		return nil, err
	}
	ready = true
	return s, nil
}

// Publish returns true once the link exists, even on a subsequent sync error.
// It never removes the destination, which may have changed concurrently.
func (s *Staged) Publish() (bool, error) {
	parent, err := s.parent.Stat()
	if err != nil {
		return false, err
	}
	now, err := os.Stat(filepath.Dir(s.name))
	if err != nil || !os.SameFile(parent, now) {
		return false, errors.New("parent changed before publication")
	}
	if err = s.install(); err != nil {
		return false, err
	}
	if err = s.parent.Sync(); err != nil {
		return true, err
	}
	return true, s.Verify()
}

func (s *Staged) Verify() error {
	original, err := s.File.Stat()
	if err != nil {
		return err
	}
	current, err := os.Lstat(s.name)
	if err != nil || !os.SameFile(original, current) {
		return errors.New("file moved during publication")
	}
	return nil
}

func (s *Staged) Close() {
	if s.File != nil {
		s.File.Close()
	}
	if s.cleanup != nil {
		s.cleanup()
	}
	s.parent.Close()
}
