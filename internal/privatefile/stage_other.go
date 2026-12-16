//go:build !linux

package privatefile

import (
	"crypto/rand"
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// Non-Linux development hosts lack O_TMPFILE. Use an owner-only staging
// directory and operate relative to the opened directory descriptor.
func (s *Staged) create() error {
	dir := int(s.parent.Fd())
	tmp := ".canary-" + rand.Text()
	if err := unix.Mkdirat(dir, tmp, 0700); err != nil {
		return err
	}
	fd, err := unix.Openat(dir, tmp, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	d := os.NewFile(uintptr(fd), "staging directory")
	s.cleanup = func() {
		if s.File != nil {
			unix.Unlinkat(fd, "content", 0)
		}
		var stage, current unix.Stat_t
		if unix.Fstat(fd, &stage) == nil && unix.Fstatat(dir, tmp, &current, unix.AT_SYMLINK_NOFOLLOW) == nil && stage.Dev == current.Dev && stage.Ino == current.Ino {
			unix.Unlinkat(dir, tmp, unix.AT_REMOVEDIR)
		}
		d.Close()
	}
	var info unix.Stat_t
	if err = unix.Fstat(fd, &info); err != nil {
		return err
	}
	if int(info.Uid) != os.Geteuid() || info.Mode&0077 != 0 {
		return errors.New("insecure staging directory")
	}
	file, err := unix.Openat(fd, "content", unix.O_CREAT|unix.O_EXCL|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	s.File = os.NewFile(uintptr(file), "content")
	s.install = func() error { return unix.Linkat(fd, "content", dir, s.base, 0) }
	return nil
}
