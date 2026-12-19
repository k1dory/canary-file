package relay

import (
	"canary-guard/internal/ledger"
	"context"
	"errors"
	"io"
	"path/filepath"
	"testing"
)

func TestOnceCancelled(t *testing.T) {
	db, err := ledger.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	seed(t, db)
	s, err := New(db, "edge", "", "https://example.invalid", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err = s.Run(ctx, true, io.Discard); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled -once returned %v", err)
	}
}
