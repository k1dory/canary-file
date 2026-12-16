package relay

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"canary-guard/internal/ledger"
	"canary-guard/internal/model"
)

func store(t *testing.T) *ledger.DB {
	t.Helper()
	db, err := ledger.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func seed(t *testing.T, db *ledger.DB) (model.Registration, model.Event, string) {
	t.Helper()
	token := model.RandomHex(32)
	reg := model.Registration{Placement: model.Placement{ID: model.RandomHex(16), Node: "edge", Path: "/test/.env", Kind: "env", PlacedAt: time.Now().UTC()},
		Hashes: map[string]string{model.Token: model.Digest(token), model.DBUser: model.Digest("a"), model.DBPassword: model.Digest("b"), model.AppUser: model.Digest("c"), model.AppPassword: model.Digest("d")}}
	if _, err := db.Register(reg, "local-only", true); err != nil {
		t.Fatal(err)
	}
	e := model.NewEvent("edge", "file.read", &reg.Placement)
	if err := db.Log(nil, e); err != nil {
		t.Fatal(err)
	}
	return reg, e, token
}

func TestSignedSyncIsolationAndReplay(t *testing.T) {
	edge, hub := store(t), store(t)
	r, e, token := seed(t, edge)
	key := bytes.Repeat([]byte{7}, 32)
	keys := map[string][]byte{"edge": key, "other": bytes.Repeat([]byte{9}, 32)}
	output := new(bytes.Buffer)
	handler := Ingest(hub, keys, output)
	server := httptest.NewServer(handler)
	defer server.Close()
	sender, err := New(edge, "edge", server.URL, "", key)
	if err != nil {
		t.Fatal(err)
	}
	if err = sender.Run(context.Background(), true, io.Discard); err != nil {
		t.Fatal(err)
	}
	p, f, err := hub.Match(token)
	if err != nil || p == nil || *p != r.Placement || f != model.Token {
		t.Fatal("remote registry mismatch", err)
	}
	rows, err := hub.Placements(true)
	if err != nil || len(rows) != 0 {
		t.Fatal("remote placement entered local watch set")
	}
	if ok, err := hub.ActiveLocal(r.ID); err != nil || ok {
		t.Fatal("imported record could arm the sensor")
	}
	if _, err := hub.Retire(model.Retirement{ID: model.RandomHex(16), Node: "edge", PlacementID: r.ID, At: time.Now().UTC()}, true); err == nil {
		t.Fatal("local retire crossed origin boundary")
	}
	if bytes.Contains(output.Bytes(), []byte(token)) || bytes.Contains(output.Bytes(), []byte(r.Hashes[model.Token])) {
		t.Fatal("secret material in alert stream")
	}
	if more, err := sender.SendOne(context.Background()); err != nil || more {
		t.Fatal("cursor did not advance")
	}
	deliver := func(node string, secret []byte, when time.Time, record model.Event, tamper bool) int {
		payload, _ := json.Marshal(record)
		stamp := strconv.FormatInt(when.Unix(), 10)
		item := ledger.Item{ID: record.ID, Kind: model.Alert, Payload: payload}
		sig := signature(secret, node, stamp, item)
		if tamper {
			payload = append(payload, ' ')
		}
		req := httptest.NewRequest(http.MethodPost, IngestPath, bytes.NewReader(payload))
		req.Header.Set(headerNode, node)
		req.Header.Set(headerID, record.ID)
		req.Header.Set(headerKind, model.Alert)
		req.Header.Set(headerTime, stamp)
		req.Header.Set(headerSignature, sig)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		checkReceipt(t, rec, record.ID)
		return rec.Code
	}
	if deliver("edge", key, time.Now(), e, false) != 204 || bytes.Count(output.Bytes(), []byte("\n")) != 1 {
		t.Fatal("replay created duplicate alert")
	}
	if deliver("edge", key, time.Now(), e, true) != 401 || deliver("edge", key, time.Now().Add(-time.Hour), e, false) != 401 || deliver("edge", keys["other"], time.Now(), e, false) != 401 {
		t.Fatal("invalid signature, timestamp or key accepted")
	}
	e.Kind = "file.modify"
	if deliver("edge", key, time.Now(), e, false) != 409 {
		t.Fatal("conflicting duplicate accepted")
	}
	e.Node = "other"
	e.ID = model.RandomHex(16)
	if deliver("other", keys["other"], time.Now(), e, false) != 409 {
		t.Fatal("event attributed across nodes")
	}
	ret := model.Retirement{ID: model.RandomHex(16), Node: "edge", PlacementID: r.ID, At: time.Now().UTC()}
	if _, err = edge.Retire(ret, true); err != nil {
		t.Fatal(err)
	}
	if err = sender.Run(context.Background(), true, io.Discard); err != nil {
		t.Fatal(err)
	}
	if p, _, err := hub.Match(token); err != nil || p != nil {
		t.Fatal("retirement not synchronized")
	}
}

func TestWebhookRetrySurvivesRestart(t *testing.T) {
	db := store(t)
	reg, event, _ := seed(t, db)
	key := bytes.Repeat([]byte{3}, 32)
	var lock sync.Mutex
	var attempts int
	dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lock.Lock()
		defer lock.Unlock()
		attempts++
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		if r.Method != "POST" || r.Header.Get("Idempotency-Key") != event.ID || r.Header.Get(headerKind) != "event" || !bytes.Contains(body, []byte(reg.ID)) || bytes.Contains(body, []byte("hashes")) {
			t.Error("wrong webhook body")
		}
		mac := hmac.New(sha256.New, key)
		fmt.Fprintf(mac, "v1\nedge\n%s\nevent\n%s\n", r.Header.Get(headerTime), event.ID)
		mac.Write(body)
		if r.Header.Get(headerSignature) != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
			t.Error("bad HMAC")
		}
		if attempts == 1 {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(204)
	}))
	defer dst.Close()
	send := func(db *ledger.DB) error {
		s, err := New(db, "edge", "", dst.URL, key)
		if err != nil {
			return err
		}
		return s.Run(context.Background(), true, io.Discard)
	}
	if err := send(db); err == nil {
		t.Fatal("503 was treated as successful delivery")
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := ledger.Open(db.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if err = send(next); err != nil {
		t.Fatal(err)
	}
	if err = send(next); err != nil {
		t.Fatal(err)
	}
	lock.Lock()
	defer lock.Unlock()
	if attempts != 2 {
		t.Fatalf("expected one retry, got %d attempts", attempts)
	}
}

func TestRejectRedirectsAndInvalidDestinations(t *testing.T) {
	db := store(t)
	seed(t, db)
	key := bytes.Repeat([]byte{1}, 32)
	for _, u := range []string{"", "http://example.invalid", "https://u:p@example.invalid/a", "https://example.invalid/a?token=1", "file:///tmp/x"} {
		if _, err := New(db, "edge", "", u, key); err == nil {
			t.Fatal("accepted unsafe URL")
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/second" {
			t.Error("redirect followed")
		}
		w.Header().Set("Location", "/second")
		w.WriteHeader(307)
	}))
	defer server.Close()
	s, err := New(db, "edge", "", server.URL, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.SendOne(context.Background()); err == nil || !strings.Contains(err.Error(), "307") {
		t.Fatal("redirect acknowledged")
	}
}

func TestKeyFiles(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "server.key")
	if err := CreateKey(path); err != nil {
		t.Fatal(err)
	}
	if err := CreateKey(path); err == nil {
		t.Fatal("overwrote key")
	}
	keys, err := Keys(root)
	if err != nil || len(keys["server"]) != 32 {
		t.Fatal("keys", err)
	}
	b, _ := os.ReadFile(path)
	if err = os.WriteFile(filepath.Join(root, "other.key"), b, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Keys(root); err == nil {
		t.Fatal("accepted shared key")
	}
	if err = os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = LoadKey(path); err == nil {
		t.Fatal("accepted insecure permissions")
	}
}
