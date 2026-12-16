package decoy

import (
	"context"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"canary-guard/internal/ledger"
)

type brokenMirror struct{}

func (brokenMirror) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestExposureWhileDBBusy(t *testing.T) {
	root := t.TempDir()
	db, err := ledger.Open(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	busy, err := ledger.Open(db.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	tx, err := busy.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	path := filepath.Join(root, ".env")
	end := make(chan error, 1)
	go func() {
		_, err := Plant(db, Options{Node: "test-host", Owner: -1, Kind: "env", Path: path, BaseURL: "https://example.invalid"})
		end <- err
	}()
	timer := time.NewTimer(300 * time.Millisecond)
	defer timer.Stop()
loop:
	for {
		select {
		case <-timer.C:
			break loop
		case err := <-end:
			t.Fatal("Plant returned early", err)
		case <-time.After(5 * time.Millisecond):
			if st, err := os.Stat(path); err == nil && st.Size() > 0 {
				var n int
				if e := tx.QueryRow("select count(*) from placements").Scan(&n); e != nil {
					t.Fatal(e)
				}
				if n == 0 {
					t.Error("final name readable although registration is blocked")
				}
				break loop
			}
		}
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := <-end; err != nil && !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}
func TestHTTPTwoMatchBrokenMirror(t *testing.T) {
	s, _, f, _ := newFixture(t)
	s.Events = brokenMirror{}
	req := httptest.NewRequest("POST", "/login", strings.NewReader(`{"username":"`+f["APP_USERNAME"]+`"}`))
	req.Header.Set("X-API-Key", f["API_TOKEN"])
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	var n int
	if err := s.DB.QueryRow("SELECT count(*) FROM journal WHERE kind='event'").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if rec.Code != 401 || n != 2 {
		t.Fatalf("HTTP %d persisted %d of 2 events", rec.Code, n)
	}
}
func TestHTTPSourceIntegrity(t *testing.T) {
	s, _, f, logs := newFixture(t)
	req := httptest.NewRequest("POST", "/login", strings.NewReader(`{"password":"`+f["APP_PASSWORD"]+`"}`))
	req.SetBasicAuth(f["APP_USERNAME"], "unknown")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 401 || !strings.Contains(logs.String(), "http_basic.app_user") || !strings.Contains(logs.String(), "http_login.app_password") || strings.Contains(logs.String(), "app_user+app_password") {
		t.Fatal("mixed authentication sources")
	}
}
func TestStreamRecovery(t *testing.T) {
	s, _, f, logs := newFixture(t)
	if err := s.AuthLog(strings.NewReader(strings.Repeat("x", (4<<20)+1) + "\n" + `{"user":"` + f["APP_USERNAME"] + `","status":"denied","timestamp":33}` + "\n")); err != nil || logs.Len() == 0 {
		t.Fatalf("missing subsequent alert, error %v", err)
	}
}

func TestHTTPAtomicMatches(t *testing.T) {
	s, _, f, logs := newFixture(t)
	if _, err := s.DB.Exec(`CREATE TRIGGER reject_second BEFORE INSERT ON journal WHEN NEW.kind='event'
 AND EXISTS(SELECT 1 FROM journal WHERE kind='event')
 BEGIN SELECT RAISE(ABORT,'test rollback'); END`); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/login", strings.NewReader(`{"username":"`+f["APP_USERNAME"]+`"}`))
	req.Header.Set("X-API-Key", f["API_TOKEN"])
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	var n int
	if err := s.DB.QueryRow("SELECT count(*) FROM journal WHERE kind='event'").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if rec.Code != 401 || n != 0 || logs.Len() != 0 {
		t.Fatalf("partial request committed: HTTP %d, rows=%d, output=%d", rec.Code, n, logs.Len())
	}
}
func TestHTTPStopsWhenDBBusy(t *testing.T) {
	s, _, f, _ := newFixture(t)
	tx, err := s.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest("GET", "/v1", nil)
	req.Header.Set("X-API-Key", f["API_TOKEN"])
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { s.handler(ctx).ServeHTTP(rec, req); close(done) }()
	cancel()
	select {
	case <-done:
		if rec.Code != 401 {
			t.Fatal(rec.Code)
		}
	case <-time.After(time.Second):
		t.Fatal("request did not stop while waiting for database")
	}
}
func TestPostgresDuplicateUser(t *testing.T) {
	for _, body := range []string{"user\x00\x00user\x00later\x00\x00", "\x00unused\x00user\x00later\x00\x00"} {
		if username([]byte(body)) != "" {
			t.Fatal("accepted ambiguous startup message")
		}
	}
}
