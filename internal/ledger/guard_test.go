package ledger

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"canary-guard/internal/model"
)

func TestRetireSerializesWithLocalOperation(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	p := model.Placement{ID: model.RandomHex(16), Node: "edge", Kind: "file", Path: "/example", PlacedAt: time.Now().UTC()}
	if _, err = db.Register(model.Registration{Placement: p}, "fid", true); err != nil {
		t.Fatal(err)
	}
	operator, err := OpenExisting(db.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer operator.Close()
	retire := model.Retirement{Node: p.Node, ID: model.RandomHex(16), PlacementID: p.ID, At: time.Now().UTC()}
	done := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ran, err := db.WhileActive(ctx, p.ID, func() error {
		started := make(chan struct{})
		go func() { close(started); _, err := operator.Retire(retire, true); done <- err }()
		<-started
		select {
		case err := <-done:
			t.Fatalf("retire completed before guarded operation: %v", err)
		case <-time.After(100 * time.Millisecond):
		}
		return nil
	})
	if !ran || err != nil {
		t.Fatal("missing operation", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("retire did not resume")
	}
	ran, err = db.WhileActive(ctx, p.ID, func() error { t.Fatal("retired placement triggered an operation"); return nil })
	if ran || err != nil {
		t.Fatal("eligible after retire", err)
	}
}

func TestGuardRejectsImportedOrCancelled(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	p := model.Placement{ID: model.RandomHex(16), Node: "edge", Kind: "file", Path: "/example", PlacedAt: time.Now().UTC()}
	if _, err = db.Register(model.Registration{Placement: p}, "", false); err != nil {
		t.Fatal(err)
	}
	noAction := func() error { t.Fatal("unexpected callback"); return nil }
	if ran, err := db.WhileActive(context.Background(), p.ID, noAction); ran || err != nil {
		t.Fatal("imported record allowed", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if ran, err := db.WhileActive(ctx, p.ID, noAction); ran || err == nil {
		t.Fatal("cancelled operation was allowed")
	}
}
