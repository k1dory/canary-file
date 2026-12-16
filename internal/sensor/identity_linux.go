package sensor

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"

	"golang.org/x/sys/unix"
)

// FileID uses exactly the fsid + opaque file_handle representation reported
// by FAN_REPORT_FID. It is not a path or a reusable inode number.
func FileID(fd int) (string, error) {
	var st unix.Statfs_t
	if err := unix.Fstatfs(fd, &st); err != nil {
		return "", err
	}
	h, _, err := unix.NameToHandleAt(fd, "", unix.AT_EMPTY_PATH)
	if err == unix.EOPNOTSUPP {
		// AT_HANDLE_FID allows identification without open_by_handle_at (6.5+).
		const atHandleFID = 0x200
		h, _, err = unix.NameToHandleAt(fd, "", unix.AT_EMPTY_PATH|atHandleFID)
	}
	if err != nil {
		return "", fmt.Errorf("file handles unavailable on this filesystem: %w", err)
	}
	b := make([]byte, 16+h.Size())
	be := binary.NativeEndian
	be.PutUint32(b[0:4], uint32(st.Fsid.Val[0]))
	be.PutUint32(b[4:8], uint32(st.Fsid.Val[1]))
	be.PutUint32(b[8:12], uint32(h.Size()))
	be.PutUint32(b[12:16], uint32(h.Type()))
	copy(b[16:], h.Bytes())
	return hex.EncodeToString(b), nil
}
