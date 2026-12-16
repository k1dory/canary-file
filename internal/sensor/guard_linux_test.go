package sensor

import (
	"context"
	"encoding/binary"
	"testing"

	"canary-guard/internal/model"
	"golang.org/x/sys/unix"
)

func TestDoNotSignalWithoutPIDFD(t *testing.T) {
	p := policy{action: "kill", uids: map[uint32]bool{1000: true}}
	for _, kind := range []string{"file.modify", "file.rename", "file.replace", "file.read"} {
		e := model.Event{Kind: kind, Action: "logged"}
		p.respond(context.Background(), &e, 99999, -1)
		want := "skipped"
		if kind == "file.read" {
			want = "logged"
		}
		if e.Action != want || e.Reason != "exited_or_no_pidfd" {
			t.Fatal(e)
		}
	}
	for _, s := range []string{"0", "-1", "1,0", "1000,", "4294967295", "abc"} {
		if _, err := UIDs(s); err == nil {
			t.Fatal("invalid UID accepted", s)
		}
	}
	if err := (Config{Node: "n", Action: "kill", Emit: func(model.Event) error { return nil }}).validate(); err == nil {
		t.Fatal("kill without UIDs")
	}
}

func TestClassifyUnrelatedReplacement(t *testing.T) {
	key := entry{"dir", "file"}
	w := &target{p: model.Placement{ID: model.RandomHex(16), Node: "host", Path: "/test/file"}, key: key, current: key, fid: "bait"}
	move := notification{mask: unix.FAN_RENAME, old: key, new: entry{"dir", "moved"}, fid: "bait"}
	if e := w.classify(move); len(e) != 1 || e[0].Kind != "file.rename" {
		t.Fatal("rename lost")
	}
	move.fid = "other"
	move.new = key
	if e := w.classify(move); len(e) != 0 {
		t.Fatal("name reused for a different file")
	}
	if e := w.classify(notification{mask: unix.FAN_MODIFY, fid: "other", path: key}); len(e) != 0 {
		t.Fatal("wrong FID matched")
	}
	if e := w.classify(notification{mask: unix.FAN_ACCESS | unix.FAN_OPEN | unix.FAN_MODIFY, fid: "bait"}); len(e) != 2 || e[0].Kind != "file.modify" || e[1].Kind != "file.read" {
		t.Fatal("coalesced mask lost")
	}
}

func FuzzDecode(f *testing.F) {
	f.Add([]byte{0})
	b := make([]byte, 32)
	binary.NativeEndian.PutUint32(b, 32)
	b[4] = unix.FANOTIFY_METADATA_VERSION
	binary.NativeEndian.PutUint16(b[6:], 24)
	binary.NativeEndian.PutUint32(b[16:], 0xffffffff)
	b[24] = unix.FAN_EVENT_INFO_TYPE_PIDFD
	binary.NativeEndian.PutUint16(b[26:], 8)
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		_, size, err := decode(b)
		if err == nil && (size < 24 || size > len(b)) {
			t.Fatal("invalid frame size")
		}
	})
}
