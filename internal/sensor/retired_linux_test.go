package sensor

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"canary-guard/internal/ledger"
	"canary-guard/internal/model"
	"golang.org/x/sys/unix"
)

func TestRetiredSourceDoesNotSuppressReplacement(t *testing.T) {
	db, err := ledger.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	register := func(name string) *target {
		p := model.Placement{ID: model.RandomHex(16), Kind: "file", Path: "/example/" + name, Node: "n1", PlacedAt: time.Now().UTC()}
		if _, err := db.Register(model.Registration{Placement: p}, name, true); err != nil {
			t.Fatal(err)
		}
		k := entry{"dir", name}
		return &target{p: p, key: k, current: k, fid: name, fd: -1}
	}
	a, b := register("a"), register("b")
	if _, err := db.Retire(model.Retirement{ID: model.RandomHex(16), At: time.Now().UTC(), Node: "n1", PlacementID: a.p.ID}, true); err != nil {
		t.Fatal(err)
	}
	var got model.Event
	w := watcher{db: db, ctx: context.Background(), policy: policy{action: "kill"}, cfg: Config{Node: "n1", Emit: func(e model.Event) error { got = e; return nil }}, groups: map[string]*target{a.p.ID: a, b.p.ID: b}}
	// A negative pidfd permits deterministic policy testing with no real signal.
	err = w.handle(b, notification{mask: unix.FAN_RENAME, old: a.key, new: b.key, fid: a.fid, pidfd: -1, pid: 30001})
	if err != nil || got.Kind != "file.replace" || got.Reason != "exited_or_no_pidfd" {
		t.Fatalf("destination policy skipped, reason=%q, err=%v", got.Reason, err)
	}
}
