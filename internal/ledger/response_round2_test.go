package ledger

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"canary-guard/internal/model"
)

func TestNoResponseUnlessJournalAcceptsEvent(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	p := model.Placement{ID: model.RandomHex(16), Node: "edge", Kind: "file", Path: "/example", PlacedAt: time.Now().UTC()}
	if _, err = db.Register(model.Registration{Placement: p}, "fid", true); err != nil {
		t.Fatal(err)
	}
	e := model.NewEvent("edge", "file.modify", &p)
	if _, err = db.Exec(`CREATE TRIGGER reject_event BEFORE INSERT ON journal WHEN NEW.kind='event'
 BEGIN SELECT RAISE(ABORT,'storage rejected event'); END`); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err = db.Respond(ctx, &e, func() { t.Fatal("reacted despite storage failure") }); err == nil {
		t.Fatal("expected journal error")
	}
	if _, err = db.Exec("DROP TRIGGER reject_event"); err != nil {
		t.Fatal(err)
	}
	// Once reserved, even an unsuccessful response cannot be resubmitted.
	if _, err = db.Respond(ctx, &e, func() { t.Fatal("retried reserved action") }); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if err = db.RecoverActions(ctx, func(got model.Event) error {
		if got.ID != e.ID || got.Action != "logged" || got.Reason != "outcome_unknown" {
			t.Fatal("unexpected recovered intent")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.ID = model.RandomHex(16)
	if ok, err := db.Respond(ctx, &e, func() { e.Action = "skipped"; e.Reason = "test_result" }); !ok || err != nil {
		t.Fatal(err)
	}
	var events bytes.Buffer
	if err = db.Events(&events, 100, p.ID); err != nil || bytes.Count(events.Bytes(), []byte("\n")) != 2 || !bytes.Contains(events.Bytes(), []byte("outcome_unknown")) || !bytes.Contains(events.Bytes(), []byte("test_result")) {
		t.Fatal("expected one final outcome per ID", err)
	}
	if _, err = db.Respond(ctx, &e, func() { t.Fatal("repeated reaction") }); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
}
