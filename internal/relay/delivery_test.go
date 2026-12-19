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

func checkReceipt(t *testing.T, w *httptest.ResponseRecorder, id string) {
	t.Helper()
	ids := w.Result().Header.Values(headerID)
	if w.Code == http.StatusNoContent {
		if len(ids) != 1 || ids[0] != id {
			t.Error("collector did not return exactly one matching receipt")
		}
	} else if len(ids) != 0 {
		t.Errorf("collector returned a receipt on HTTP %d", w.Code)
	}
}

func TestIngestErrorsAndRetry(t *testing.T) {
	hub, edge := store(t), store(t)
	reg, _, _ := seed(t, edge)
	key := make([]byte, 32)
	h := Ingest(hub, map[string][]byte{"edge": key}, nil)
	body, _ := json.Marshal(reg)
	send := func(ctx context.Context, data []byte, extraIDs ...string) int {
		item := ledger.Item{ID: reg.ID, Kind: model.Register, Payload: data}
		stamp := strconv.FormatInt(time.Now().Unix(), 10)
		r := httptest.NewRequestWithContext(ctx, "POST", IngestPath, bytes.NewReader(data))
		r.Header.Set(headerNode, "edge")
		r.Header.Set(headerID, item.ID)
		for _, id := range extraIDs {
			r.Header.Add(headerID, id)
		}
		r.Header.Set(headerKind, item.Kind)
		r.Header.Set(headerTime, stamp)
		r.Header.Set(headerSignature, signature(key, "edge", stamp, item))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		checkReceipt(t, w, item.ID)
		return w.Code
	}
	ctx := context.Background()
	if code := send(ctx, body, reg.ID); code != 400 {
		t.Errorf("duplicate request ID returned %d", code)
	}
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
	reg, _, _ := seed(t, edge)
	ret := model.Retirement{ID: model.RandomHex(16), Node: "edge", PlacementID: reg.ID, At: time.Now().UTC()}
	if _, err := edge.Retire(ret, true); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	var calls atomic.Int32
	var output bytes.Buffer
	h := Ingest(hub, map[string][]byte{"edge": key}, &output)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1)%2 == 1 {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			checkReceipt(t, rec, r.Header.Get(headerID))
			if rec.Code != 204 {
				t.Error(rec.Code)
			}
			panic(http.ErrAbortHandler) // Drop the connection after commit, before any response.
		}
		h.ServeHTTP(w, r)
	}))
	defer server.Close()
	sender, err := New(edge, "edge", server.URL, "", key)
	if err != nil {
		t.Fatal(err)
	}
	// Avoid transparent retries on reused HTTP connections.
	sender.client.Transport = &http.Transport{DisableKeepAlives: true}
	ctx := context.Background()
	for _, kind := range []string{model.Register, model.Alert, model.Retire} {
		before, _, err := edge.Window(ctx, sender.sink)
		if err != nil {
			t.Fatal(err)
		}
		if sent, err := sender.SendOne(ctx); sent || err == nil {
			t.Fatalf("%s: lost response was acknowledged", kind)
		}
		if after, _, err := edge.Window(ctx, sender.sink); err != nil || after != before {
			t.Fatalf("%s: cursor changed after lost response: %v", kind, err)
		}
		if sent, err := sender.SendOne(ctx); !sent || err != nil {
			t.Fatalf("%s: retry failed: %v", kind, err)
		}
	}
	server.Close()
	stats, err := hub.Stats()
	if err != nil || stats.Events != 1 || calls.Load() != 6 || bytes.Count(output.Bytes(), []byte("\n")) != 1 {
		t.Fatal("duplicate or lost record", err)
	}
	rows, err := hub.Placements(false)
	if err != nil || len(rows) != 1 || rows[0].RetiredAt == "" {
		t.Fatal("registration or retirement missing", err)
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

func TestHubRejectsInvalidReceipt(t *testing.T) {
	edge := store(t)
	reg, event, _ := seed(t, edge)
	ctx := context.Background()
	const untrusted = "untrusted-receipt-value"
	for _, tc := range []struct {
		name string
		code int
		ids  []string
	}{
		{"old-hub", 204, nil},
		{"empty", 204, []string{""}},
		{"other-record", 204, []string{event.ID}},
		{"untrusted", 204, []string{untrusted}},
		{"repeated", 204, []string{reg.ID, reg.ID}},
		{"ambiguous", 204, []string{reg.ID, untrusted}},
		{"combined", 204, []string{reg.ID + ", " + event.ID}},
		{"accepted", 202, []string{reg.ID}},
		{"failed", 503, []string{reg.ID}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for _, id := range tc.ids {
					w.Header().Add(headerID, id)
				}
				w.WriteHeader(tc.code)
			}))
			defer server.Close()
			s, err := New(edge, "edge", server.URL, "", make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			check := func(mode string, err error) {
				t.Helper()
				if err == nil {
					t.Fatalf("%s accepted an invalid receipt", mode)
				}
				if strings.Contains(err.Error(), untrusted) {
					t.Fatalf("%s echoed an untrusted header", mode)
				}
				if after, _, err := edge.Window(ctx, s.sink); err != nil || after != 0 {
					t.Fatalf("%s changed the cursor: %v", mode, err)
				}
			}
			sent, err := s.SendOne(ctx)
			check("SendOne", err)
			if sent {
				t.Fatal("invalid receipt counted as sent")
			}
			check("once", s.Run(ctx, true, io.Discard))
			check("replay", s.Replay(ctx))
		})
	}
}

func TestWebhookIgnoresCollectorReceipts(t *testing.T) {
	db := store(t)
	seed(t, db)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add(headerID, "unrelated")
		w.Header().Add(headerID, "duplicate")
		w.WriteHeader(299)
	}))
	defer server.Close()
	s, err := New(db, "edge", "", server.URL, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if sent, err := s.SendOne(context.Background()); !sent || err != nil {
		t.Fatal("webhook rejected successful POST", err)
	}
}
