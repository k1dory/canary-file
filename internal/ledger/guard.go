package ledger

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"canary-guard/internal/model"
)

const activeLocalQuery = `SELECT EXISTS(SELECT 1 FROM placements p JOIN journal j ON j.id=p.id WHERE p.id=? AND p.retired_at IS NULL AND j.local=1)`

func (db *DB) ActiveLocal(id string) (bool, error) {
	var ok bool
	err := db.QueryRow(activeLocalQuery, id).Scan(&ok)
	return ok, err
}

// WhileActive serializes a short local operation with retire. BEGIN IMMEDIATE
// holds the SQLite writer lock across the check and callback, including when
// the operator uses another connection or process. Never call db from fn.
func (db *DB) WhileActive(ctx context.Context, id string, fn func() error) (bool, error) {
	return db.guard(ctx, id, func(*sql.Tx) error { return fn() })
}

func (db *DB) guard(ctx context.Context, id string, fn func(*sql.Tx) error) (bool, error) {
	// Do not let database/sql auto-rollback while the callback is running.
	conn, err := db.Conn(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	tx, err := conn.BeginTx(context.Background(), nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var active bool
	if err = tx.QueryRowContext(ctx, activeLocalQuery, id).Scan(&active); err != nil || !active {
		return false, err
	}
	if err = ctx.Err(); err != nil {
		return false, err
	}
	if err = fn(tx); err != nil {
		return true, err
	}
	return true, tx.Commit()
}

// Respond attempts a reaction only after SQLite has accepted the event.
// Both journal writes are in the same transaction. Readers see only the
// final outcome. The OS signal itself cannot be rolled back on a crash.
func (db *DB) Respond(ctx context.Context, e *model.Event, decide func()) (bool, error) {
	if e.Placement == nil || e.Node != e.Placement.Node || !model.SignalKind(e.Kind) {
		return false, ErrInvalid
	}
	if err := e.Validate(); err != nil {
		return false, err
	}
	return db.guard(ctx, e.Placement.ID, func(tx *sql.Tx) error {
		fresh, err := insert(tx, e.ID, model.Alert, true, e)
		if err != nil {
			return err
		}
		if !fresh {
			return ErrConflict
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		decide()
		if err = e.Validate(); err != nil {
			return err
		}
		result, err := json.Marshal(e)
		if err != nil {
			return err
		}
		updated, err := tx.Exec("UPDATE journal SET payload=? WHERE id=? AND local=1 AND kind='event'", result, e.ID)
		if err != nil {
			return err
		}
		n, err := updated.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return errors.New("missing journal entry for local response")
		}
		return nil
	})
}
