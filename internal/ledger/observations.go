package ledger

import (
	"context"
	"encoding/json"
	"io"

	"canary-guard/internal/model"
)

type Lookup func(value string) (*model.Placement, string, error)

// Observe keeps the digest lookups and all detections for one request in
// one snapshot. A concurrent retire either precedes or follows the request.
func (db *DB) Observe(ctx context.Context, build func(Lookup) ([]model.Event, error)) ([]model.Event, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	events, err := build(func(value string) (*model.Placement, string, error) { return match(ctx, tx, value) })
	if err != nil {
		return nil, err
	}
	fresh := events[:0]
	for _, e := range events {
		if err = e.Validate(); err != nil {
			return nil, err
		}
		ok, err := insert(tx, e.ID, model.Alert, true, e)
		if err != nil {
			return nil, err
		}
		if ok {
			fresh = append(fresh, e)
		}
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return fresh, nil
}

// Mirror sends optional copies of committed events, never secrets or digests.
func Mirror(w io.Writer, events ...model.Event) {
	if w == nil {
		return
	}
	enc := json.NewEncoder(w)
	for _, e := range events {
		if err := enc.Encode(e); err != nil {
			return
		}
	}
}
