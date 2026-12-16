package ledger

import (
	"encoding/json"
	"fmt"
	"strings"
)

type Delivery struct {
	Channel       string `json:"channel"`
	DestinationID string `json:"destination_id"`
	Pending       int64  `json:"pending"`
}

type Stats struct {
	PendingActions int64      `json:"pending_actions"`
	Node           string     `json:"node"`
	Events         int64      `json:"events"`
	Remote         int64      `json:"remote_active"`
	Deliveries     []Delivery `json:"deliveries"`
}

func (db *DB) Track(sink string) error {
	_, err := db.Exec("INSERT OR IGNORE INTO cursors(sink,seq) VALUES(?,0)", sink)
	return err
}

func (db *DB) Stats() (Stats, error) {
	s := Stats{Deliveries: []Delivery{}}
	if err := db.QueryRow(`SELECT coalesce((SELECT value FROM settings WHERE name='node'),''),
	 (SELECT count(*) FROM journal WHERE kind='event'),
	 (SELECT count(*) FROM pending_actions),
	 (SELECT count(*) FROM placements p JOIN journal j ON j.id=p.id WHERE j.local=0 AND p.retired_at IS NULL)`).Scan(&s.Node, &s.Events, &s.PendingActions, &s.Remote); err != nil {
		return s, err
	}
	rows, err := db.Query(`SELECT c.sink,CASE WHEN c.sink LIKE 'hub-%'
	 THEN (SELECT count(*) FROM journal j WHERE j.seq>c.seq AND j.local=1)
	 ELSE (SELECT count(*) FROM journal j WHERE j.seq>c.seq AND j.kind='event') END
	 FROM cursors c ORDER BY c.sink`)
	if err != nil {
		return s, err
	}
	defer rows.Close()
	for rows.Next() {
		var sink string
		var d Delivery
		if err := rows.Scan(&sink, &d.Pending); err != nil {
			return s, err
		}
		mode, id, ok := strings.Cut(sink, "-")
		if !ok || len(id) != 64 {
			return s, fmt.Errorf("malformed journal cursor")
		}
		d.Channel = mode
		d.DestinationID = id[:12]
		s.Deliveries = append(s.Deliveries, d)
	}
	return s, rows.Err()
}

// SetArmed replaces the current coverage snapshot, written only by the
// exclusive watcher. Readers ignore it when that process no longer holds the lock.
func (db *DB) SetArmed(armed map[string]bool) error {
	b, err := json.Marshal(armed)
	if err != nil {
		return err
	}
	_, err = db.Exec("INSERT INTO settings(name,value) VALUES('armed',?) ON CONFLICT(name) DO UPDATE SET value=excluded.value", string(b))
	return err
}
func (db *DB) Armed() (map[string]bool, error) {
	var data string
	if err := db.QueryRow("SELECT coalesce((SELECT value FROM settings WHERE name='armed'),'{}')").Scan(&data); err != nil {
		return nil, err
	}
	var armed map[string]bool
	err := json.Unmarshal([]byte(data), &armed)
	return armed, err
}
