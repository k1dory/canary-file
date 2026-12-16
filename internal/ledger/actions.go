package ledger

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"canary-guard/internal/model"
)

const unknownOutcome = "outcome_unknown"

// The intent is a complete, conservative event that can be delivered after
// a crash. It contains no pidfd, no command and no instructions to execute.
func (db *DB) reserveAction(ctx context.Context, e model.Event) ([]byte, bool, error) {
	if e.Placement == nil || e.Node != e.Placement.Node || !model.SignalKind(e.Kind) {
		return nil, false, ErrInvalid
	}
	if err := e.Validate(); err != nil {
		return nil, false, err
	}
	e.Action, e.Reason = "logged", unknownOutcome
	payload, err := json.Marshal(e)
	if err != nil {
		return nil, false, err
	}
	active, err := db.guard(ctx, e.Placement.ID, func(tx *sql.Tx) error {
		res, err := tx.Exec(`INSERT INTO pending_actions(id,payload)
   SELECT ?,? FROM placements WHERE id=? AND node=?
   AND NOT EXISTS (SELECT 1 FROM journal WHERE id=?) ON CONFLICT(id) DO NOTHING`, e.ID, payload, e.Placement.ID, e.Node, e.ID)
		return changedOne(res, err)
	})
	return payload, active, err
}

func changedOne(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrConflict
	}
	return nil
}

// Respond commits the intent first. Only the original live event may enter
// decide. A retry or a second call with a pending/completed ID cannot do so.
// False with no error means the placement was already inactive at reservation.
func (db *DB) Respond(ctx context.Context, e *model.Event, decide func()) (bool, error) {
	payload, active, err := db.reserveAction(ctx, *e)
	if err != nil || !active {
		return false, err
	}

	decided := false
	err = db.finishAction(payload, *e, func(tx *sql.Tx) error {
		// Retire can commit between the reservation and this BEGIN IMMEDIATE.
		// Recheck while the writer lock covers both the decision and the result.
		var stillActive bool
		if err := tx.QueryRow(activeLocalQuery, e.Placement.ID).Scan(&stillActive); err != nil {
			return err
		}
		switch {
		case !stillActive:
			e.Action, e.Reason = "skipped", "retired"
		case ctx.Err() != nil:
			e.Action, e.Reason = "skipped", "shutting_down"
		default:
			decide()
		}
		decided = true
		if err := e.Validate(); err != nil {
			return err
		}
		data, err := json.Marshal(e)
		if err != nil {
			return err
		}
		return changedOne(tx.Exec("UPDATE journal SET payload=? WHERE id=? AND local=1 AND kind='event'", data, e.ID))
	})
	if err != nil && decided {
		// An error writing the outcome must never repeat an external action.
		// If the retry also fails, recovery still has the original intent.
		if retryErr := db.finishAction(payload, *e, nil); retryErr != nil {
			return true, errors.Join(err, retryErr)
		}
		return true, nil
	}
	return true, err
}

// Removing the intent, accepting the journal row and finalizing its fields
// are one transaction. Other connections see either the intent or the final
// record. A cancelled request must not roll back a decision mid-callback.
func (db *DB) finishAction(payload []byte, e model.Event, finalize func(*sql.Tx) error) error {
	if err := e.Validate(); err != nil {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = changedOne(tx.Exec("DELETE FROM pending_actions WHERE id=? AND payload=?", e.ID, payload)); err != nil {
		return err
	}
	fresh, err := insert(tx, e.ID, model.Alert, true, e)
	if err != nil {
		return err
	}
	if !fresh {
		return ErrConflict
	}
	if finalize != nil {
		if err = finalize(tx); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RecoverActions is called only by the holder of watch.lock at startup.
// Recovery records uncertainty. It never interprets saved process metadata
// as an action, even when the PID is still live or has been reused.
func (db *DB) RecoverActions(ctx context.Context, emit func(model.Event) error) error {
	for {
		var id string
		var payload []byte
		err := db.QueryRowContext(ctx, "SELECT id,payload FROM pending_actions ORDER BY rowid LIMIT 1").Scan(&id, &payload)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var e model.Event
		if strictDecode(payload, &e) != nil || e.ID != id || e.Action != "logged" || e.Reason != unknownOutcome ||
			e.Placement == nil || e.Node != e.Placement.Node || !model.SignalKind(e.Kind) || e.Validate() != nil {
			return errors.New("invalid pending action, inspect the private database")
		}
		if err = db.CheckNode(e.Node); err != nil {
			return err
		}
		if err = db.finishAction(payload, e, nil); err != nil {
			return fmt.Errorf("recover pending action %s: %w", id, err)
		}
		if emit != nil {
			if err = emit(e); err != nil {
				return err
			}
		}
	}
}
