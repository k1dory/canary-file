// Package ledger keeps a durable event log and independent delivery cursors.
// Registration, digest indexing and publication are one SQLite transaction.
package ledger

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"canary-guard/internal/model"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

type DB struct {
	*sql.DB
	Dir string
}

const schema = `
CREATE TABLE IF NOT EXISTS journal (
 seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE NOT NULL, kind TEXT NOT NULL,
 local INTEGER NOT NULL, payload BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS journal_kind ON journal(kind,seq);
CREATE TABLE IF NOT EXISTS placements (
 id TEXT PRIMARY KEY REFERENCES journal(id), node TEXT NOT NULL, path TEXT NOT NULL,
 identity TEXT NOT NULL, retired_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS active_path ON placements(node,path) WHERE retired_at IS NULL;
CREATE TABLE IF NOT EXISTS digests (
 digest TEXT PRIMARY KEY, field TEXT NOT NULL, placement TEXT NOT NULL REFERENCES placements(id)
);
CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cursors (sink TEXT PRIMARY KEY, seq INTEGER NOT NULL);
`

func privateOwner(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid()) && (info.IsDir() || st.Nlink == 1)
}

func Open(dir string) (*DB, error) { return open(dir, true) }

// OpenExisting refuses to create state after a typo in a reader or relay.
func OpenExisting(dir string) (*DB, error) { return open(dir, false) }

func open(dir string, create bool) (*DB, error) {
	if dir == "" {
		return nil, errors.New("empty state directory")
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if create {
		if err = os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() || !privateOwner(fi) || fi.Mode().Perm()&0077 != 0 {
		return nil, errors.New("state must be a private directory owned by this user (0700)")
	}
	file := filepath.Join(dir, "canary.db")
	if create {
		f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			if err = f.Close(); err != nil {
				return nil, err
			}
		} else if !os.IsExist(err) {
			return nil, err
		}
	}
	if st, err := os.Lstat(file); err != nil || !st.Mode().IsRegular() || !privateOwner(st) || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("database must be a private, singly linked regular file owned by this user (0600)")
	}
	u := url.URL{Scheme: "file", Path: file}
	db, err := sql.Open("sqlite", u.String()+"?mode=rw&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if !create {
		var node string
		if err = db.QueryRow("SELECT value FROM settings WHERE name='node'").Scan(&node); err != nil {
			db.Close()
			return nil, fmt.Errorf("state not initialized, check -state: %w", err)
		}
	}
	if _, err = db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &DB{db, dir}, nil
}

type Item struct {
	Seq     int64
	ID      string
	Kind    string
	Payload []byte
}

type Stored struct {
	model.Placement
	Local     bool   `json:"local"`
	RetiredAt string `json:"retired_at,omitempty"`
	Identity  string `json:"-"`
}

const placementsQuery = `SELECT j.payload,j.local,p.identity,coalesce(p.retired_at,'') FROM placements p JOIN journal j ON j.id=p.id`

func (db *DB) Placements(activeLocal bool) ([]Stored, error) {
	q := placementsQuery
	if activeLocal {
		q += " WHERE j.local=1 AND p.retired_at IS NULL"
	}
	rows, err := db.Query(q + " ORDER BY j.seq")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Stored
	for rows.Next() {
		var raw []byte
		var s Stored
		if err = rows.Scan(&raw, &s.Local, &s.Identity, &s.RetiredAt); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(raw, &s.Placement); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

type queryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (db *DB) Match(value string) (*model.Placement, string, error) {
	return match(context.Background(), db, value)
}
func match(ctx context.Context, db queryer, value string) (*model.Placement, string, error) {
	if value == "" || len(value) > 512 {
		return nil, "", nil
	}
	var raw []byte
	var field string
	err := db.QueryRowContext(ctx, `SELECT j.payload,d.field FROM digests d JOIN placements p ON d.placement=p.id
	 JOIN journal j ON j.id=p.id WHERE d.digest=? AND p.retired_at IS NULL`, model.Digest(value)).Scan(&raw, &field)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	var p model.Placement
	if err = json.Unmarshal(raw, &p); err != nil {
		return nil, "", err
	}
	return &p, field, nil
}

var (
	ErrInvalid  = errors.New("invalid record or sender")
	ErrConflict = errors.New("record conflicts with journal")
)

func uniqueError(err error) error {
	var se *sqlite.Error
	if errors.As(err, &se) && (se.Code() == sqlite3.SQLITE_CONSTRAINT_UNIQUE || se.Code() == sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY) {
		return ErrConflict
	}
	return err
}
func committed(tx *sql.Tx) (bool, error) {
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func insert(tx *sql.Tx, id, kind string, local bool, record any) (bool, error) {
	data, err := json.Marshal(record)
	if err != nil {
		return false, err
	}
	r, err := tx.Exec("INSERT INTO journal(id,kind,local,payload) VALUES(?,?,?,?) ON CONFLICT(id) DO NOTHING", id, kind, local, data)
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	if err != nil {
		return false, err
	}
	if n == 1 {
		return true, nil
	}
	var match bool
	if err = tx.QueryRow("SELECT kind=? AND local=? AND payload=? FROM journal WHERE id=?", kind, local, data, id).Scan(&match); err != nil {
		return false, err
	}
	if !match {
		return false, ErrConflict
	}
	return false, nil
}

func (db *DB) Register(reg model.Registration, identity string, local bool) (bool, error) {
	return db.register(context.Background(), reg, identity, local, nil)
}

// RegisterEmpty reserves the path and digests before allowing creation of
// an empty, inaccessible file. No credential may be written by install.
// The file has to exist for a successful placement to enter the journal.
func (db *DB) RegisterEmpty(reg model.Registration, identity string, install func() error) error {
	fresh, err := db.register(context.Background(), reg, identity, true, install)
	if err == nil && !fresh {
		return ErrConflict
	}
	return err
}
func (db *DB) register(ctx context.Context, reg model.Registration, identity string, local bool, install func() error) (bool, error) {
	if err := reg.Validate(); err != nil {
		return false, errors.Join(ErrInvalid, err)
	}
	if local && identity == "" {
		return false, errors.New("missing local file identity")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if local {
		if err = bindNode(tx, reg.Node); err != nil {
			return false, err
		}
	}
	fresh, err := insert(tx, reg.ID, model.Register, local, reg)
	if err == nil && !fresh && local {
		var same bool
		if err = tx.QueryRow("SELECT identity=? FROM placements WHERE id=?", identity, reg.ID).Scan(&same); err == nil && !same {
			err = ErrConflict
		}
	}
	if err != nil || !fresh {
		return false, err
	}
	_, err = tx.Exec("INSERT INTO placements(id,node,path,identity) VALUES(?,?,?,?)", reg.ID, reg.Node, reg.Path, identity)
	if err != nil {
		return false, fmt.Errorf("cannot register placement (is this path already active?): %w", uniqueError(err))
	}
	for field, digest := range reg.Hashes {
		if _, err = tx.Exec("INSERT INTO digests(digest,field,placement) VALUES(?,?,?)", digest, field, reg.ID); err != nil {
			return false, uniqueError(err)
		}
	}
	if install != nil {
		if err = install(); err != nil {
			return false, err
		}
	}
	return committed(tx)
}

func (db *DB) Retire(r model.Retirement, local bool) (bool, error) {
	return db.retire(context.Background(), r, local)
}
func (db *DB) retire(ctx context.Context, r model.Retirement, local bool) (bool, error) {
	if !model.ValidID(r.ID) || !model.ValidID(r.PlacementID) || !model.ValidNode(r.Node) || r.At.IsZero() {
		return false, fmt.Errorf("%w: invalid retirement", ErrInvalid)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	fresh, err := insert(tx, r.ID, model.Retire, local, r)
	if err != nil || !fresh {
		return false, err
	}
	res, err := tx.Exec(`UPDATE placements SET retired_at=? WHERE id=? AND node=? AND retired_at IS NULL
	 AND EXISTS (SELECT 1 FROM journal j WHERE j.id=placements.id AND j.local=?)`,
		r.At.UTC().Format(time.RFC3339Nano), r.PlacementID, r.Node, local)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return false, err
	} else if n != 1 {
		return false, fmt.Errorf("%w: unknown or inactive placement for this node", ErrConflict)
	}
	return committed(tx)
}

// Add records observations. Imported messages are data only. They are never
// used to construct the local set of kernel watches or send signals.
func (db *DB) Add(e model.Event, local bool) (bool, error) {
	return db.add(context.Background(), e, local)
}
func (db *DB) add(ctx context.Context, e model.Event, local bool) (bool, error) {
	if err := e.Validate(); err != nil {
		return false, errors.Join(ErrInvalid, err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if !local && e.Placement != nil {
		var data []byte
		err = tx.QueryRow("SELECT payload FROM journal WHERE id=? AND local=0 AND kind=?", e.Placement.ID, model.Register).Scan(&data)
		if errors.Is(err, sql.ErrNoRows) {
			return false, ErrConflict
		}
		if err != nil {
			return false, err
		}
		var p model.Placement
		if err = json.Unmarshal(data, &p); err != nil {
			return false, err
		}
		if p.Node != e.Node || p != *e.Placement {
			return false, fmt.Errorf("%w: placement does not belong to sender", ErrConflict)
		}
	}
	fresh, err := insert(tx, e.ID, model.Alert, local, e)
	if err != nil || !fresh {
		return false, err
	}
	return committed(tx)
}

func (db *DB) Log(w io.Writer, e model.Event) error {
	fresh, err := db.Add(e, true)
	if err != nil {
		return err
	}
	if fresh {
		Mirror(w, e)
	}
	return nil
}

func (db *DB) Events(out io.Writer, limit int, placementID string) error {
	if placementID != "" && !model.ValidID(placementID) {
		return errors.New("invalid placement ID")
	}
	if limit < 1 {
		return errors.New("limit must be positive")
	}
	q := "SELECT seq,payload FROM journal WHERE kind='event'"
	var args []any
	if placementID != "" {
		q += " AND json_extract(CAST(payload AS TEXT),'$.placement.id')=?"
		args = append(args, placementID)
	}
	rows, err := db.Query("SELECT payload FROM ("+q+" ORDER BY seq DESC LIMIT ?) ORDER BY seq", append(args, limit)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var data []byte
		if err = rows.Scan(&data); err != nil {
			return err
		}
		if _, err = out.Write(append(data, '\n')); err != nil {
			return err
		}
	}
	return rows.Err()
}

func strictDecode(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

// Receive returns only the canonical, newly inserted alert for optional output.
func (db *DB) Receive(ctx context.Context, node string, i Item) (*model.Event, error) {
	if !model.ValidNode(node) || !model.ValidID(i.ID) {
		return nil, ErrInvalid
	}
	switch i.Kind {
	case model.Register:
		var r model.Registration
		if strictDecode(i.Payload, &r) != nil || r.Node != node || r.ID != i.ID {
			return nil, ErrInvalid
		}
		_, err := db.register(ctx, r, "", false, nil)
		return nil, err
	case model.Retire:
		var r model.Retirement
		if strictDecode(i.Payload, &r) != nil || r.Node != node || r.ID != i.ID {
			return nil, ErrInvalid
		}
		_, err := db.retire(ctx, r, false)
		return nil, err
	case model.Alert:
		var e model.Event
		if strictDecode(i.Payload, &e) != nil || e.Node != node || e.ID != i.ID {
			return nil, ErrInvalid
		}
		fresh, err := db.add(ctx, e, false)
		if err != nil || !fresh {
			return nil, err
		}
		return &e, nil
	}
	return nil, ErrInvalid
}

// BindNode prevents accidental relabelling of a local journal after a host
// rename or a change to the command line.
func (db *DB) BindNode(node string) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = bindNode(tx, node); err != nil {
		return err
	}
	return tx.Commit()
}
func bindNode(tx *sql.Tx, node string) error {
	if !model.ValidNode(node) {
		return errors.New("invalid -node, use a short hostname or stable identifier")
	}
	if _, err := tx.Exec("INSERT OR IGNORE INTO settings(name,value) VALUES('node',?)", node); err != nil {
		return err
	}
	return checkNode(tx, node)
}
func (db *DB) CheckNode(node string) error { return checkNode(db, node) }

func checkNode(db queryer, node string) error {
	var recorded string
	if err := db.QueryRowContext(context.Background(), "SELECT value FROM settings WHERE name='node'").Scan(&recorded); err != nil {
		return err
	}
	if recorded != node {
		return fmt.Errorf("state belongs to node %q, set -node accordingly", recorded)
	}
	return nil
}
