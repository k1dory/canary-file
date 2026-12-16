package sensor

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

type entry struct{ dir, name string }

type notification struct {
	mask           uint64
	pid, pidfd     int
	fid            string
	path, old, new entry
}

var errMalformed = errors.New("malformed fanotify event")

// The kernel may return information records in any order. Never assume
// fixed file handle sizes or a particular position of the pidfd record.
func decode(b []byte) (notification, int, error) {
	n := notification{pidfd: -1}
	endian := binary.NativeEndian
	if len(b) < unix.FAN_EVENT_METADATA_LEN {
		return n, 0, errMalformed
	}
	size, off := int(endian.Uint32(b)), int(endian.Uint16(b[6:]))
	if b[4] != unix.FANOTIFY_METADATA_VERSION || size > len(b) || off < unix.FAN_EVENT_METADATA_LEN || off > size {
		return n, 0, errMalformed
	}
	n.mask = endian.Uint64(b[8:])
	if fd := int32(endian.Uint32(b[16:])); fd >= 0 {
		return n, 0, fmt.Errorf("unexpected fanotify object fd %d", fd)
	}
	n.pid = int(int32(endian.Uint32(b[20:])))
	for off < size {
		if size-off < 4 {
			return n, 0, errMalformed
		}
		info := b[off:size]
		l := int(endian.Uint16(info[2:]))
		if l < 4 || l > len(info) {
			return n, 0, errMalformed
		}
		d := info[4:l]
		off += l
		switch info[0] {
		case unix.FAN_EVENT_INFO_TYPE_PIDFD:
			if len(d) < 4 || n.pidfd >= 0 {
				return n, 0, errMalformed
			}
			n.pidfd = int(int32(endian.Uint32(d)))
		case unix.FAN_EVENT_INFO_TYPE_FID, unix.FAN_EVENT_INFO_TYPE_DFID, unix.FAN_EVENT_INFO_TYPE_DFID_NAME, unix.FAN_EVENT_INFO_TYPE_OLD_DFID_NAME, unix.FAN_EVENT_INFO_TYPE_NEW_DFID_NAME:
			if len(d) < 16 {
				return n, 0, errMalformed
			}
			end := 16 + int(endian.Uint32(d[8:]))
			if end < 16 || end > len(d) {
				return n, 0, errMalformed
			}
			id := hex.EncodeToString(d[:end])
			if info[0] == unix.FAN_EVENT_INFO_TYPE_FID || info[0] == unix.FAN_EVENT_INFO_TYPE_DFID {
				n.fid = id
				continue
			}
			i := bytes.IndexByte(d[end:], 0)
			if i < 0 {
				return n, 0, errMalformed
			}
			item := entry{dir: id, name: string(d[end : end+i])}
			switch info[0] {
			case unix.FAN_EVENT_INFO_TYPE_OLD_DFID_NAME:
				n.old = item
			case unix.FAN_EVENT_INFO_TYPE_NEW_DFID_NAME:
				n.new = item
			default:
				n.path = item
			}
		}
	}
	return n, size, nil
}
