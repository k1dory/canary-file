package decoy

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"canary-guard/internal/ledger"
	"canary-guard/internal/model"
)

func newFixture(t *testing.T) (Service, model.Placement, map[string]string, *bytes.Buffer) {
	t.Helper()
	root := t.TempDir()
	db, err := ledger.Open(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	o := Options{Node: "test-host", Owner: -1, Kind: "env", Path: filepath.Join(root, ".env"), BaseURL: "http://127.0.0.1:9559", Label: "backup"}
	p, err := Plant(db, o)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p.Path)
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]string{}
	for line := range strings.SplitSeq(string(b), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			fields[k] = v
		}
	}
	logs := new(bytes.Buffer)
	return Service{DB: db, Node: o.Node, Events: logs, Diagnostics: io.Discard}, p, fields, logs
}

func TestNoOverwriteAndRegistry(t *testing.T) {
	s, p, fields, _ := newFixture(t)
	for _, k := range []string{"API_TOKEN", "APP_PASSWORD", "APP_USERNAME", "DB_USER", "DB_PASSWORD"} {
		got, _, err := s.DB.Match(fields[k])
		if err != nil || got == nil || *got != p {
			t.Fatalf("missing match for %s", k)
		}
	}
	if fields["DB_HOST"] != "127.0.0.1" || fields["DB_PORT"] != "15432" {
		t.Fatal("unexpected postgres defaults")
	}
	info, err := os.Stat(p.Path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("wrong decoy permissions")
	}
	before, _ := os.ReadFile(p.Path)
	sym := p.Path + ".sym"
	if err = os.Symlink(p.Path, sym); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{p.Path, sym, filepath.Join(s.DB.Dir, "test")} {
		if _, err = Plant(s.DB, Options{Node: p.Node, Kind: "file", Path: name, Owner: -1}); err == nil {
			t.Fatal("unsafe placement accepted")
		}
	}
	after, _ := os.ReadFile(p.Path)
	if !bytes.Equal(before, after) {
		t.Fatal("existing file modified")
	}
	if err = os.Remove(p.Path); err != nil {
		t.Fatal(err)
	}
	if _, err = Plant(s.DB, Options{Node: p.Node, Kind: "file", Path: p.Path, Owner: -1}); err == nil {
		t.Fatal("duplicate active placement")
	}
	if _, err = os.Stat(p.Path); !os.IsNotExist(err) {
		t.Fatal("orphaned file on transaction rollback")
	}
	var count int
	if err = s.DB.QueryRow("SELECT count(*) FROM journal").Scan(&count); err != nil || count != 1 {
		t.Fatal("orphaned journal entry")
	}
	r := model.Retirement{Node: p.Node, ID: model.RandomHex(16), PlacementID: p.ID, At: time.Now().UTC()}
	if _, err = s.DB.Retire(r, true); err != nil {
		t.Fatal(err)
	}
	if match, _, err := s.DB.Match(fields["API_TOKEN"]); err != nil || match != nil {
		t.Fatal("retired decoy triggered")
	}
	second, err := Plant(s.DB, Options{Node: p.Node, Kind: "env", Path: p.Path, BaseURL: "https://example.invalid", Owner: -1})
	if err != nil || second.ID == p.ID {
		t.Fatal("new placement failed", err)
	}
	rows, err := s.DB.Placements(false)
	if err != nil || len(rows) != 2 || rows[0].RetiredAt == "" || rows[1].RetiredAt != "" {
		t.Fatal("history lost")
	}
}

func TestHTTPAndAuthLogsDoNotLeak(t *testing.T) {
	s, p, f, logs := newFixture(t)
	h := s.Handler()
	cases := []struct{ header, user, pass, body, kind, evidence string }{
		{"Bearer unknown", "", "", "", "", ""},
		{"", "outsider", "not-a-canary", "", "", ""},
		{"Bearer " + f["API_TOKEN"], "", "", "", "secret.api_token", "http.api_token"},
		{"key", "", "", "", "secret.api_token", "http.api_token"},
		{"", f["APP_USERNAME"], "wrong", "", "secret.app_login", "http_basic.app_user"},
		{"", f["APP_USERNAME"], f["APP_PASSWORD"], "", "secret.app_login", "http_basic.app_user+app_password"},
		{"", "other", f["DB_PASSWORD"], "", "secret.db_password", "http_basic.db_password"},
		{"", "", "", fmt.Sprintf(`{"username":"other","password":"%s"}`, f["APP_PASSWORD"]), "secret.app_login", "http_login.app_password"},
	}
	for i, tc := range cases {
		logs.Reset()
		r := httptest.NewRequest("POST", "/login?private=do-not-log-this", strings.NewReader(tc.body))
		r.RemoteAddr = "192.0.2.1:12345"
		r.Header.Set("X-Forwarded-For", "192.0.2.2")
		if tc.header == "key" {
			r.Header.Set("X-API-Key", f["API_TOKEN"])
		} else {
			r.Header.Set("Authorization", tc.header)
		}
		if tc.user != "" {
			r.SetBasicAuth(tc.user, tc.pass)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != 401 || rec.Body.Len() != 0 {
			t.Fatalf("unexpected response %d", i)
		}
		if tc.kind == "" {
			if logs.Len() != 0 {
				t.Fatalf("unknown login alerted, case %d", i)
			}
			continue
		}
		var e model.Event
		if err := json.Unmarshal(logs.Bytes(), &e); err != nil {
			t.Fatal(err)
		}
		if e.Kind != tc.kind || e.Evidence != tc.evidence || e.Placement == nil || e.Placement.ID != p.ID || e.SourceIP != "192.0.2.1" {
			t.Fatalf("wrong event in case %d", i)
		}
	}
	logs.Reset()
	rows := fmt.Sprintf("%s\n"+`{"user":"%s","state_code":"28P01","timestamp":"2026-10-10 12:00:00.001 UTC","remote_host":"192.0.2.7","message":"never-keep-this"}`+"\n"+
		`{"user":"%s","state_code":"00000"}`+"\n"+`{"user":"%s","status":"denied","remote_host":"::1"}`+"\n",
		"invalid", f["DB_USER"], f["DB_USER"], f["APP_USERNAME"])
	if err := s.AuthLog(strings.NewReader(rows)); err != nil {
		t.Fatal(err)
	}
	if bytes.Count(logs.Bytes(), []byte("\n")) != 2 || !strings.Contains(logs.String(), "2026-10-10T12:00:00.001Z") {
		t.Fatal("unexpected authlog output")
	}
	var history bytes.Buffer
	if err := s.DB.Events(&history, 100, p.ID); err != nil {
		t.Fatal(err)
	}
	if bytes.Count(history.Bytes(), []byte("\n")) != 8 {
		t.Fatal("incomplete persisted events")
	}
	names, err := filepath.Glob(filepath.Join(s.DB.Dir, "canary.db*"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		history.Write(raw)
	}
	for _, s := range []string{f["API_TOKEN"], f["APP_PASSWORD"], f["APP_USERNAME"], f["DB_USER"], f["DB_PASSWORD"], "not-a-canary", "do-not-log-this", "never-keep-this"} {
		if bytes.Contains(history.Bytes(), []byte(s)) {
			t.Fatal("credential or raw request found in journal")
		}
	}
}

func packet(code uint32, b string) []byte {
	p := binary.BigEndian.AppendUint32(nil, uint32(len(b)+8))
	return append(binary.BigEndian.AppendUint32(p, code), b...)
}

func TestPostgresRejectsBeforePassword(t *testing.T) {
	s, _, fields, logs := newFixture(t)
	certServer := httptest.NewTLSServer(http.NotFoundHandler())
	defer certServer.Close()
	for _, secure := range []bool{false, true} {
		logs.Reset()
		var tc *tls.Config
		if secure {
			tc = certServer.TLS.Clone()
		}
		client, server := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer server.Close()
			server.SetDeadline(time.Now().Add(3 * time.Second))
			s.postgres(server, tc)
		}()
		client.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := client.Write(packet(sslRequest, "")); err != nil {
			t.Fatal(err)
		}
		var response [1]byte
		if _, err := io.ReadFull(client, response[:]); err != nil {
			t.Fatal(err)
		}
		if secure {
			if response[0] != 'S' {
				t.Fatal("no TLS offered")
			}
			cc := certServer.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			cc.ServerName = "127.0.0.1"
			client = tls.Client(client, cc)
			// httptest's certificate has an IP SAN for 127.0.0.1.
		} else if response[0] != 'N' {
			t.Fatal("unexpected negotiation")
		}
		start := packet(196608, "user\x00"+fields["DB_USER"]+"\x00database\x00reports\x00\x00")
		if _, err := client.Write(start); err != nil {
			t.Fatal(err)
		}
		resp, err := io.ReadAll(client)
		if err != nil || len(resp) < 6 || resp[0] != 'E' || !bytes.Contains(resp, []byte("28000")) {
			t.Fatal("PostgreSQL did not refuse before authentication", err)
		}
		client.Close()
		<-done
		if !strings.Contains(logs.String(), "postgres_startup.db_user") || strings.Contains(logs.String(), fields["DB_USER"]) {
			t.Fatal("bad PostgreSQL alert")
		}
	}
	for _, data := range []string{"user\x00x", "user\x00\x00", "user\x00a\x00user\x00b\x00\x00"} {
		if username([]byte(data)) != "" {
			t.Fatal("bad startup parameters accepted")
		}
	}
	if _, _, err := startup(bytes.NewReader([]byte{0xff, 0xff, 0xff, 0xff, 0, 3, 0, 0})); err == nil {
		t.Fatal("oversized startup accepted")
	}
}

func TestListenerGuards(t *testing.T) {
	for _, addr := range []string{":0", "0.0.0.0:0", "[::]:0", "192.0.2.1:0", "localhost:0"} {
		if l, err := listen(addr, false); err == nil {
			l.Close()
			t.Fatal("unprotected listener", addr)
		}
	}
	s, _, _, _ := newFixture(t)
	ctx, stop := context.WithCancel(context.Background())
	stop()
	if err := s.Serve(ctx, Listen{HTTP: "127.0.0.1:0", PostgreSQL: "127.0.0.1:0"}); err != nil {
		t.Fatal(err)
	}
}
