package ledger

import (
	"context"
	"strings"
)

// Window gives a finite range for one drain, even while watch keeps appending.
func (db *DB) Window(ctx context.Context, sink string) (after, through int64, err error) {
	err = db.QueryRowContext(ctx, `SELECT seq, coalesce((SELECT max(seq) FROM journal),0) FROM cursors WHERE sink=?`, sink).Scan(&after, &through)
	return
}

func (db *DB) Next(ctx context.Context, sink string, after, through int64) (Item, error) {
	var i Item
	q := "SELECT seq,id,kind,payload FROM journal WHERE seq>? AND seq<=?"
	if strings.HasPrefix(sink, "hub-") {
		q += " AND local=1"
	} else {
		q += " AND kind='event'"
	}
	err := db.QueryRowContext(ctx, q+" ORDER BY seq LIMIT 1", after, through).Scan(&i.Seq, &i.ID, &i.Kind, &i.Payload)
	return i, err
}

func (db *DB) Ack(ctx context.Context, sink string, seq int64) error {
	_, err := db.ExecContext(ctx, "UPDATE cursors SET seq=max(seq,?) WHERE sink=?", seq, sink)
	return err
}
