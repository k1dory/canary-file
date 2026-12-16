package ledger

import (
	"context"
	"database/sql"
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
