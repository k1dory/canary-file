package sensor

import (
	"path/filepath"

	"golang.org/x/sys/unix"
)

func lockHeld(dir string) (bool, error) {
	fd, err := unix.Open(filepath.Join(dir, "watch.lock"), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err == unix.ENOENT {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer unix.Close(fd)
	err = unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB)
	if err == unix.EWOULDBLOCK {
		return true, nil
	}
	return false, err
}

func fileStatus(name, want string) string {
	fd, err := unix.Open(name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err == unix.ENOENT || err == unix.ENOTDIR {
		return "missing"
	}
	if err != nil {
		return "unavailable"
	}
	defer unix.Close(fd)
	id, err := FileID(fd)
	if err != nil {
		return "unavailable"
	}
	if id != want {
		return "different_file"
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		return "unavailable"
	}
	if st.Mode&0777 == 0 {
		return "inaccessible"
	}
	return "original"
}
