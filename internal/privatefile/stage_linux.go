package privatefile

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func (s *Staged) create() error {
	dir := int(s.parent.Fd())
	fd, err := unix.Openat(dir, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if err != nil {
		return fmt.Errorf("create unnamed file (filesystem must support O_TMPFILE): %w", err)
	}
	s.File = os.NewFile(uintptr(fd), "unnamed")
	s.install = func() error {
		// /proc/self/fd also works for users without CAP_DAC_READ_SEARCH.
		return unix.Linkat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", fd), dir, s.base, unix.AT_SYMLINK_FOLLOW)
	}
	return nil
}
