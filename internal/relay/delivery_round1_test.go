package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"canary-guard/internal/ledger"
	"canary-guard/internal/model"
)

func TestOnceUsesSnapshot(t *testing.T) {
	db := store(t)
	r, _, _ := seed(t, db)
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if requests.Add(1) == 1 {
			if err := db.Log(nil, model.NewEvent("edge", "file.read", &r.Placement)); err != nil {
				t.Error(err)
			}
		}
		w.WriteHeader(202)
	}))
	defer server.Close()
	s, err := New(db, "edge", "", server.URL, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Run(context.Background(), true, io.Discard); err != nil {
		t.Fatal(err)
	}
	stats, err := db.Stats()
	if err != nil || requests.Load() != 1 || len(stats.Deliveries) != 1 || stats.Deliveries[0].Pending != 1 {
		t.Fatal("did not stop at original queue boundary", stats, err)
	}
	if err = s.Run(context.Background(), true, io.Discard); err != nil || requests.Load() != 2 {
		t.Fatal(err)
	}
}

func TestIngestErrorsAndRetry(t *testing.T) {
	hub, edge := store(t), store(t)
	reg, _, _ := seed(t, edge)
	key := make([]byte, 32)
	h := Ingest(hub, map[string][]byte{"edge": key}, nil)
	body, _ := json.Marshal(reg)
	send := func(ctx context.Context, data []byte) int {
		item := ledger.Item{ID: reg.ID, Kind: model.Register, Payload: data}
		stamp := strconv.FormatInt(time.Now().Unix(), 10)
		r := httptest.NewRequestWithContext(ctx, "POST", IngestPath, bytes.NewReader(data))
		r.Header.Set(headerNode, "edge")
		r.Header.Set(headerID, item.ID)
		r.Header.Set(headerKind, item.Kind)
		r.Header.Set(headerTime, stamp)
		r.Header.Set(headerSignature, signature(key, "edge", stamp, item))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	ctx := context.Background()
	if code := send(ctx, []byte("{")); code != 400 {
		t.Fatalf("invalid JSON returned %d", code)
	}
	if code := send(ctx, []byte(strings.Repeat("x", 129<<10))); code != 413 {
		t.Fatalf("oversized request returned %d", code)
	}
	tx, err := hub.Begin()
	if err != nil {
		t.Fatal(err)
	}
	timeout, cancel := context.WithTimeout(ctx, 60*time.Millisecond)
	defer cancel()
	result := make(chan int, 1)
	go func() { result <- send(timeout, body) }()
	select {
	case code := <-result:
		if code != 503 {
			t.Errorf("database unavailable returned %d", code)
		}
	case <-time.After(time.Second):
		t.Error("cancellation did not interrupt the connection wait")
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if code := send(ctx, body); code != 204 {
			t.Fatalf("retry failed: %d", code)
		}
	}
	rows, err := hub.Placements(false)
	if err != nil || len(rows) != 1 {
		t.Fatal("replay", err)
	}
}

func TestCollectorResponseLostAfterCommit(t *testing.T) {
	hub, edge := store(t), store(t)
	seed(t, edge)
	key := make([]byte, 32)
	var calls atomic.Int32
	var output bytes.Buffer
	h := Ingest(hub, map[string][]byte{"edge": key}, &output)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(headerKind) == model.Alert && calls.Add(1) == 1 {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			if rec.Code != 204 {
				t.Error(rec.Code)
			}
			w.WriteHeader(503)
			return
		}
		h.ServeHTTP(w, r)
	}))
	defer server.Close()
	sender, err := New(edge, "edge", server.URL, "", key)
	if err != nil {
		t.Fatal(err)
	}
	if err = sender.Run(context.Background(), true, io.Discard); err == nil {
		t.Fatal("lost response was acknowledged")
	}
	if err = sender.Run(context.Background(), true, io.Discard); err != nil {
		t.Fatal(err)
	}
	server.Close()
	stats, err := hub.Stats()
	if err != nil || stats.Events != 1 || calls.Load() != 2 || bytes.Count(output.Bytes(), []byte("\n")) != 1 {
		t.Fatal("duplicate or lost record", err)
	}
}
func TestReplayRestoresHubWithoutRewinding(t *testing.T) {
	edge, hub, restored := store(t), store(t), store(t)
	_, _, token := seed(t, edge)
	key := make([]byte, 32)
	keys := map[string][]byte{"edge": key}
	original := Ingest(hub, keys, nil)
	replacement := Ingest(restored, keys, nil)
	var useBackup atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if useBackup.Load() {
			replacement.ServeHTTP(w, r)
		} else {
			original.ServeHTTP(w, r)
		}
	}))
	defer srv.Close()
	sender, err := New(edge, "edge", srv.URL, "", key)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err = sender.Run(ctx, true, io.Discard); err != nil {
		t.Fatal(err)
	}
	useBackup.Store(true)
	for range 2 {
		if err = sender.Replay(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if p, _, err := restored.Match(token); err != nil || p == nil {
		t.Fatal("registration missing after replay", err)
	}
	stats, err := restored.Stats()
	if err != nil || stats.Events != 1 {
		t.Fatal("history was not replayed exactly once", err)
	}
	if sent, err := sender.SendOne(ctx); sent || err != nil {
		t.Fatal("unexpected rewind", err)
	}
	hook, err := New(edge, "edge", "", srv.URL, key)
	if err != nil {
		t.Fatal(err)
	}
	if err = hook.Replay(ctx); err == nil {
		t.Fatal("webhook replay allowed")
	}
}

func TestHubDoesNotAcceptGenericSuccess(t *testing.T) {
	db := store(t)
	seed(t, db)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(200)
		io.WriteString(w, "generic success")
	}))
	defer srv.Close()
	sender, err := New(db, "edge", srv.URL, "", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err = sender.Run(context.Background(), true, io.Discard); err == nil {
		t.Error("generic response advanced the collector cursor")
	}
	stats, err := db.Stats()
	if err != nil || len(stats.Deliveries) != 1 || stats.Deliveries[0].Pending != 2 {
		t.Fatal("lost items", err)
	}
}
