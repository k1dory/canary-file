package ledger

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"canary-guard/internal/model"
)

func responseFixture(t *testing.T) (*DB, model.Event) {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	p := model.Placement{ID: model.RandomHex(16), Node: "edge", Kind: "file", Path: "/example", PlacedAt: time.Now().UTC()}
	if _, err = db.Register(model.Registration{Placement: p}, "fid", true); err != nil {
		t.Fatal(err)
	}
	e := model.NewEvent("edge", "file.rename", &p)
	uid := uint32(11001)
	e.Process = &model.Process{PID: 3021, Name: "test-worker", UID: &uid, EUID: &uid}
	e.From, e.To = p.Path, p.Path+".moved"
	return db, e
}

// The only external action in this test is a controlled exit of the test
// child. No real process is signalled. No Go defers run at the crash point.
func TestResponseIntentSurvivesProcessExit(t *testing.T) {
	if raw := os.Getenv("CANARY_EXIT_DURING_RESPONSE"); raw != "" {
		db, err := OpenExisting("state")
		if err != nil {
			t.Fatal(err)
		}
		var e model.Event
		if err = json.Unmarshal([]byte(raw), &e); err != nil {
			t.Fatal(err)
		}
		_, err = db.Respond(context.Background(), &e, func() { os.Exit(82) })
		t.Fatal("crash point not reached", err)
	}
	db, e := responseFixture(t)
	dir := filepath.Dir(db.Dir)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(exe, "-test.run=^TestResponseIntentSurvivesProcessExit$")
	child.Dir = dir
	child.Env = []string{"TMPDIR=" + dir, "CANARY_EXIT_DURING_RESPONSE=" + string(b)}
	output, err := child.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 82 {
		t.Fatalf("fixture failed: %v, %s", err, output)
	}
	reopened, err := OpenExisting(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	var pending []byte
	if err = reopened.QueryRow("SELECT payload FROM pending_actions WHERE id=?", e.ID).Scan(&pending); err != nil {
		t.Fatal("lost intent after abrupt exit", err)
	}
	var got model.Event
	if err = json.Unmarshal(pending, &got); err != nil || got.ID != e.ID || got.Reason != "outcome_unknown" || got.Action != "logged" || got.Process == nil || got.Process.PID != e.Process.PID || got.From != e.From || got.To != e.To || !got.At.Equal(e.At) {
		t.Fatal("missing intent metadata", err)
	}
	var n int
	if err = reopened.QueryRow("SELECT count(*) FROM journal WHERE id=?", e.ID).Scan(&n); err != nil || n != 0 {
		t.Fatal("incomplete intent published", err)
	}
	if _, err = reopened.Respond(context.Background(), &e, func() { t.Fatal("retried uncertain response") }); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err = reopened.Add(e, true); !errors.Is(err, ErrConflict) {
		t.Fatal("ordinary insert reused pending ID", err)
	}
	checkResponseCounts(t, reopened, 1, 0)
	// Retiring while down must not lose the original event.
	_, err = reopened.Retire(model.Retirement{ID: model.RandomHex(16), Node: e.Node, PlacementID: e.Placement.ID, At: time.Now().UTC()}, true)
	if err != nil {
		t.Fatal(err)
	}
	n = 0
	emit := func(recovered model.Event) error {
		n++
		checkResponseCounts(t, reopened, 0, 1)
		if recovered.ID != e.ID || recovered.Action != "logged" || recovered.Reason != unknownOutcome ||
			recovered.Process == nil || recovered.Process.Name != e.Process.Name || recovered.Placement == nil || *recovered.Placement != *e.Placement {
			t.Fatal("lost original event")
		}
		return nil
	}
	if err = reopened.RecoverActions(ctx, emit); err != nil {
		t.Fatal(err)
	}
	again, err := OpenExisting(reopened.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if err = again.RecoverActions(ctx, emit); err != nil || n != 1 {
		t.Fatal("duplicate recovery", err, n)
	}
	checkResponseCounts(t, again, 0, 1)
}

func checkResponseCounts(t *testing.T, db *DB, pending, events int64) {
	t.Helper()
	s, err := db.Stats()
	if err != nil || s.PendingActions != pending || s.Events != events {
		t.Fatal("unexpected response counts", s, err)
	}
}

func TestActionStorageFaults(t *testing.T) {
	const deferred = `CREATE TABLE fail_at_commit (id TEXT REFERENCES journal(id) DEFERRABLE INITIALLY DEFERRED);`
	const violate = ` BEGIN INSERT INTO fail_at_commit(id) VALUES ('missing-id'); END;`
	const rejectUpdate = `CREATE TRIGGER reject_update BEFORE UPDATE OF payload ON journal
 BEGIN SELECT RAISE(ABORT,'update failed'); END;`
	for _, tc := range []struct {
		name, setup                string
		wantCall, wantErr, pending bool
	}{
		{"reservation-insert", `CREATE TRIGGER no_intent BEFORE INSERT ON pending_actions BEGIN SELECT RAISE(ABORT,'insert failed'); END`, false, true, false},
		{"reservation-commit", deferred + `CREATE TRIGGER no_intent AFTER INSERT ON pending_actions` + violate, false, true, false},
		{"outcome-update", rejectUpdate, true, false, false},
		{"outcome-commit", deferred + `CREATE TRIGGER no_outcome AFTER UPDATE OF payload ON journal` + violate, true, false, false},
		{"outcome-and-retry", rejectUpdate + `CREATE TRIGGER no_retry BEFORE INSERT ON journal
 WHEN json_extract(CAST(NEW.payload AS TEXT),'$.action')='sigkill_sent'
 BEGIN SELECT RAISE(ABORT,'retry failed'); END;`, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, e := responseFixture(t)
			if _, err := db.Exec(tc.setup); err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			calls := 0
			_, err := db.Respond(ctx, &e, func() {
				calls++
				e.Action = "sigkill_sent" // simulated outcome, no system call
			})
			if (err != nil) != tc.wantErr || (calls != 0) != tc.wantCall || calls > 1 {
				t.Fatalf("calls=%d, error=%v", calls, err)
			}
			if !tc.wantCall {
				checkResponseCounts(t, db, 0, 0)
				return
			}
			if _, err = db.Respond(ctx, &e, func() { t.Fatal("duplicate response") }); !errors.Is(err, ErrConflict) {
				t.Fatal("duplicate did not conflict", err)
			}
			if tc.pending {
				checkResponseCounts(t, db, 1, 0)
			}
			if err = db.RecoverActions(ctx, nil); err != nil {
				t.Fatal(err)
			}
			checkResponseCounts(t, db, 0, 1)
			row, err := db.Next(ctx, "webhook", 0, 100)
			if err != nil {
				t.Fatal(err)
			}
			var got model.Event
			if err = json.Unmarshal(row.Payload, &got); err != nil || got.ID != e.ID {
				t.Fatal("wrong outcome ID", err)
			}
			if tc.pending {
				if got.Action != "logged" || got.Reason != unknownOutcome {
					t.Fatal("unknown outcome incorrectly asserted")
				}
			} else if got.Action != "sigkill_sent" || got.Reason != "" {
				t.Fatal("lost known outcome")
			}
		})
	}
}

func TestRetireBetweenReservationAndDecision(t *testing.T) {
	db, e := responseFixture(t)
	// Simulate the state seen when retire commits just before the second BEGIN.
	if _, err := db.Exec(`CREATE TRIGGER retire_immediately AFTER INSERT ON pending_actions
 BEGIN UPDATE placements SET retired_at='2026-01-02T03:04:05Z'; END`); err != nil {
		t.Fatal(err)
	}
	ok, err := db.Respond(context.Background(), &e, func() { t.Fatal("reacted after retire") })
	if err != nil || !ok || e.Action != "skipped" || e.Reason != "retired" {
		t.Fatal("missing retirement outcome", err)
	}
	checkResponseCounts(t, db, 0, 1)
}

func TestPendingMigrationKeepsHistoryAndCursor(t *testing.T) {
	db, e := responseFixture(t)
	const sink = "hub-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	ctx := context.Background()
	if err := db.Track(sink); err != nil {
		t.Fatal(err)
	}
	_, through, err := db.Window(ctx, sink)
	if err != nil || through <= 0 {
		t.Fatal(err)
	}
	if err = db.Ack(ctx, sink, through); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Add(e, true); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("DROP TABLE pending_actions"); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	upgraded, err := OpenExisting(db.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.Close()
	checkResponseCounts(t, upgraded, 0, 1)
	after, end, err := upgraded.Window(ctx, sink)
	if err != nil || after != through || end <= after {
		t.Fatal("lost cursor", err, after, end)
	}
	next, err := upgraded.Next(ctx, sink, after, end)
	if err != nil || next.ID != e.ID {
		t.Fatal("lost first unsent item", err)
	}
}

func TestOnlyIntentVisibleDuringDecision(t *testing.T) {
	db, e := responseFixture(t)
	reader, err := OpenExisting(db.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ok, err := db.Respond(ctx, &e, func() {
		checkResponseCounts(t, reader, 1, 0)
		e.Action, e.Reason = "skipped", "test_result"
		cancel() // cancellation after a decision cannot discard the result
	})
	if !ok || err != nil {
		t.Fatal("outcome lost after cancellation", err)
	}
	checkResponseCounts(t, reader, 0, 1)
}

func TestRecoveryRejectsInvalidIntent(t *testing.T) {
	db, e := responseFixture(t)
	data, err := json.Marshal(e) // missing the explicit unknown-outcome marker
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("INSERT INTO pending_actions VALUES(?,?)", e.ID, data); err != nil {
		t.Fatal(err)
	}
	if err = db.RecoverActions(context.Background(), func(model.Event) error {
		t.Fatal("published corrupted intent")
		return nil
	}); err == nil {
		t.Fatal("bad intent accepted")
	}
	checkResponseCounts(t, db, 1, 0)
}
